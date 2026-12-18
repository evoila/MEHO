# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Pure-function OpenAPI 3.0/3.1 spec parser.

Reads a YAML or JSON OpenAPI document and returns a list of
:class:`EndpointDescriptorProto`. T2 (#403) consumes the output to
upsert :class:`meho_backplane.db.models.EndpointDescriptor` rows.

No DB session, no LLM call, no event loop. The only side effects are
the file read or HTTP GET that pulls the spec bytes — the parsing
itself is pure.

YAML parsing prefers ``yaml.CSafeLoader`` (LibYAML) for speed on large
specs and falls back to the pure-Python ``yaml.SafeLoader`` when
LibYAML isn't built into the local PyYAML wheel. Both loaders refuse
the unsafe constructors that turn YAML into RCE.

Supported spec dialects:

* OpenAPI 3.0.x (the vCenter / vi-json baseline at v0.2).
* OpenAPI 3.1.x (jsonschema 2020-12-compatible; newer customer specs).

Out of scope (no conversion performed in-process):

* Swagger 2.0 — rejected with an actionable :exc:`UnsupportedSpecError`
  that names the conversion path: pass the file to ``meho connector
  ingest`` as ``file://`` and the CLI converts it to OpenAPI 3 on the
  operator's machine (#5028), or convert it locally with
  ``swagger2openapi`` and ingest the result. The backplane stays
  3.x-only on purpose: the conversion runs in the CLI, so the vendor's
  file never goes to an outside converter. See the Harbor 2.x
  ``swagger.yaml`` exemplar (#1532).
* GraphQL SDL / WSDL / protobuf — separate parsers; v0.2.next.
* Cross-document ``$ref`` (``$ref: "other.yaml#/..."``) — raises
  :exc:`UnsupportedSpecError`.

Nested ``$ref`` handling (#3095): only the top-level ref under each
parameter / body schema is inlined; nested ``$ref`` strings are
preserved verbatim, and every ``#/components/schemas/*`` component they
transitively reference is **bundled** into the stored
``parameter_schema`` under its own ``components.schemas`` key. The
dispatcher's jsonschema validator resolves the nested refs as plain
JSON Pointers into the stored document itself — no registry, no spec
re-read — so a stored descriptor validates params standalone. A nested
ref to a component the spec never defines fails the ingest with
:exc:`InvalidSchemaError` (same posture as a dangling top-level ref);
before #3095 it was stored silently and crashed dispatch with an
unhandled ``PointerToNowhere``. ``response_schema`` gets the same bundle
(#6485), so a connector's safety floor sees the shared schemas of the answer, for example a
``password`` field inside a ``Client`` schema. A ref to a component the
spec never defines is left as it is in the answer schema: nothing
validates against it at dispatch, so it must not fail the ingest.

Known limitation: when an operation declares two parameters with the
same ``name`` in different ``in`` locations (e.g. a ``cluster`` path
param **and** a ``cluster`` query param on the same op), the
flattened ``parameter_schema`` keys collide on the property name and
only the latter wins. OpenAPI 3.1 does allow this combination, but
the vCenter / NSX / SDDC Manager specs in scope for v0.2 never
exercise it. T2's registration helper logs a warning when it spots a
collision; T1 produces what the spec literally says.
"""

from __future__ import annotations

import functools
import hashlib
import io
import ipaddress
import json
import re
import socket
from collections.abc import Callable, Iterable, Iterator, Sequence
from dataclasses import dataclass
from typing import Any, cast
from urllib.parse import urljoin, urlparse

import httpx
import yaml
from jsonschema.exceptions import ValidationError as _JsonSchemaValidationError
from jsonschema.exceptions import best_match as _best_schema_error
from jsonschema.protocols import Validator as _JsonSchemaValidator
from jsonschema.validators import validator_for as _validator_for
from openapi_spec_validator.schemas import schema_v30 as _oas30_schema
from openapi_spec_validator.schemas import schema_v31 as _oas31_schema

from meho_backplane.connectors._shared.call_headers import RESERVED_CALL_HEADERS
from meho_backplane.connectors._shared.pinned_transport import build_pinned_sync_transport
from meho_backplane.delete_names import (
    destructive_action_name_in_path,
    is_destructive_action_name,
)
from meho_backplane.operations._rfc6570 import split_path_operator
from meho_backplane.operations.ingest.exceptions import (
    InvalidSchemaError,
    InvalidSpecError,
    UnsupportedSpecError,
    UpstreamNotSpecError,
)
from meho_backplane.operations.ingest.refs import (
    collect_component_schema_closure as _collect_component_schema_closure,
)
from meho_backplane.operations.ingest.refs import (
    find_unresolvable_local_refs as _find_unresolvable_local_refs,
)
from meho_backplane.operations.ingest.refs import (
    normalize_boolean_schema as _normalize_boolean_schema,
)
from meho_backplane.operations.ingest.refs import (
    resolve_shallow_ref as _resolve_shallow_ref,
)
from meho_backplane.operations.ingest.refs import (
    select_media_type_schema as _select_media_type_schema,
)
from meho_backplane.operations.ingest.schemas import (
    EndpointDescriptorProto,
    SafetyLevel,
)
from meho_backplane.operations.ingest.spec_address import (
    UnreadableSpecAddressError,
    existing_stored_form,
    web_url,
)

__all__ = [
    "InvalidSchemaError",
    "InvalidSpecError",
    "ParsedSpecProvenance",
    "UnsupportedSpecError",
    "UpstreamNotSpecError",
    "classify_spec_origin",
    "default_safety_posture",
    "detect_spec_format",
    "parse_openapi",
    "parse_openapi_with_provenance",
    "read_spec_info_version",
    "register_spec_path_refusal",
]

#: Prefix of the audit label the catalog shipped-spec on-ramp assigns
#: (``spec:<resource>``, #1975). Combined with the presence of inline
#: ``content`` it distinguishes a MEHO-authored shipped ingest from an
#: operator's inline upload — see :func:`classify_spec_origin`.
_SHIPPED_SPEC_URI_PREFIX = "spec:"


@dataclass(frozen=True, slots=True)
class ParsedSpecProvenance:
    """Provenance facts captured while a spec's raw bytes are loaded.

    Emitted by :func:`parse_openapi_with_provenance` so the ingest
    pipeline can persist a durable, non-spoofable record of what was
    ingested (#2291):

    * ``uri`` — the audit label exactly as presented (the value passed
      as ``spec_path_or_uri``); ``spec:`` / ``https://`` / ``file:///``
      / ``docs:`` form preserved.
    * ``sha256`` — hex digest over the raw spec bytes (fetched body or
      uploaded content), computed before any decode so a hand-mutated
      upload and a genuine fetch of the same label are distinguishable.
    * ``origin`` — ``fetched`` | ``inline`` | ``shipped`` per
      :func:`classify_spec_origin`.
    """

    uri: str
    sha256: str
    origin: str


def classify_spec_origin(spec_path_or_uri: str, content: str | None) -> str:
    """Classify how a spec's bytes reached the backplane.

    Three origins, derived from what the ingest request already carries
    (no extra threading from the REST/MCP/CLI entry points):

    * ``fetched`` — no inline ``content``; the bytes came from the
      ``https`` GET in :func:`_fetch_spec_bytes`.
    * ``shipped`` — inline ``content`` **and** a ``spec:`` audit label:
      the MEHO-authored catalog on-ramp uploads shipped package data
      under ``uri=f"spec:{resource}"`` (#1975), which is categorically
      different from an operator's hand-mutated upload.
    * ``inline`` — inline ``content`` under any other label
      (``file:///`` / ``docs:`` / a vendor ``https`` URL reused as the
      label): an operator-uploaded spec.

    The ``spec:`` label is an internal convention the catalog route
    assigns, not operator input on the inline on-ramp, so it is a sound
    discriminator for record-and-surface provenance.
    """
    if content is None:
        return "fetched"
    if spec_path_or_uri.startswith(_SHIPPED_SPEC_URI_PREFIX):
        return "shipped"
    return "inline"


try:
    # LibYAML-backed loader — ~5-10x faster on the 10 MB ``vi-json.yaml``
    # spec than the pure-Python fallback. Optional because PyYAML wheels
    # for some platforms / Python versions ship without LibYAML support.
    _YamlLoader: type[yaml.SafeLoader] = yaml.CSafeLoader
except AttributeError:  # pragma: no cover — PyYAML always ships SafeLoader
    _YamlLoader = yaml.SafeLoader


class _SpecYamlLoader(_YamlLoader):  # type: ignore[misc]
    """Spec loader that keeps YAML date/timestamp scalars as raw text.

    Stock PyYAML applies the YAML 1.1 implicit ``timestamp`` resolver,
    so an unquoted ``example: 2000-01-23T04:56:07.000+00:00`` in a
    vendor spec constructs a :class:`datetime.datetime` (and a date-only
    ``2024-01-15`` a :class:`datetime.date`). Those objects ride verbatim
    into the ``parameter_schema`` / ``response_schema`` JSON columns and
    then blow up stdlib ``json.dumps`` at ``session.flush()`` with
    ``Object of type datetime is not JSON serializable``. OAS 3.1 limits
    YAML tags to the JSON Schema ruleset, which excludes the timestamp
    tag — the resolver is over-typing a value the author meant as a
    string.

    Returning the node's raw scalar text preserves the author's exact
    spelling and keeps the subtree JSON-serializable. ``add_constructor``
    copies the parent loader's constructor table onto this subclass
    before mutating it (PyYAML copy-on-write), so the module-global
    ``CSafeLoader`` / ``SafeLoader`` other call sites use (catalog,
    kubeconfig, topology import) stay unmutated.
    """


# The implicit ``timestamp`` resolver is the only stock YAML 1.1 resolver
# that yields a non-JSON-serializable Python object; hand back the node's
# raw scalar text instead. Covers both the full-timestamp and date-only
# shapes (both carry this tag) and leaves quoted strings untouched.
_SpecYamlLoader.add_constructor(
    "tag:yaml.org,2002:timestamp",
    lambda loader, node: node.value,
)


# OpenAPI 3.0.x and 3.1.x are the two supported major.minor pairs.
# Patch level (the third digit) is accepted as-is — semver-style
# bugfix versions never change the parser's contract.
_SUPPORTED_OPENAPI_RE = re.compile(r"^3\.(0|1)(\.\d+)?$")

# Operator-facing remediation appended to the Swagger-2.0 rejection.
# The parser stays OpenAPI-3.x-only on purpose: the conversion runs in
# the CLI on the operator's machine (#5028), so no spec-conversion
# dependency lands in the backplane. The CLI converts only files it
# reads itself (file:// and docs:), so a Swagger 2.0 file reached here
# either came over https:// (the backplane fetched it) or from a client
# that does not convert. The CLI path comes first; a local converter
# is the fallback. No hosted converter is named: it would send the
# vendor's file to an outside service.
_SWAGGER_2_CONVERSION_REMEDIATION = (
    "download the file and pass it to `meho connector ingest --spec "
    "file:///path/to/swagger.yaml`; the CLI converts Swagger 2.0 to "
    "OpenAPI 3 on your machine before the upload. Or convert it to "
    "OpenAPI 3 yourself with a local tool (e.g. `npx swagger2openapi "
    "swagger.yaml -o openapi.yaml`) and ingest the converted document"
)

# Operator-facing remediation appended to the SSRF-guard rejections
# (non-https scheme + non-public destination). The backplane only fetches
# ``https`` public URLs, so a spec that lives inside the operator's own
# network (a lab file, a pod-filesystem path, an internal artifact host the
# CLI can reach) is unreachable by remote fetch by design. The remedy is
# the inline on-ramp (#1535): ``meho connector ingest`` reads a
# ``file:///`` or ``docs:`` source locally and uploads its bytes as inline
# content, which bypasses the fetch path's scheme + destination guard
# entirely. Naming it here makes the path self-serviceable instead of
# leaving operators to publish internal specs to the public internet. The
# wording is deliberately path-free (no resolved IP / hostname) so the
# rejection is not a network-topology oracle for the caller.
_INLINE_SPEC_ONRAMP_REMEDIATION = (
    "for a spec inside your own network, pass it as a `file:///path` or "
    "`docs:<product>-<version>/<file>` source so the CLI uploads it inline "
    "(no public-internet fetch needed)"
)

# Path-parameter placeholders look like ``{cluster}`` / ``{vm-id}`` /
# ``{filter.names}``. Compiled once and reused per operation.
_PATH_PARAM_RE = re.compile(r"\{([^{}/]+)\}")


def _require_spec_mapping(value: Any, label: str) -> dict[str, Any]:
    """Return ``value`` as a dict, or raise :exc:`InvalidSpecError` naming ``label``.

    The OpenAPI ``components`` container and each of its sub-objects
    (``schemas`` / ``parameters`` / ``responses`` / ``requestBodies``)
    must be mappings; a scalar or list there is a malformed spec. Callers
    pass ``spec.get(key) or {}`` so an absent key arrives as the empty
    mapping and validates trivially.
    """
    if not isinstance(value, dict):
        raise InvalidSpecError(f"{label!r} must be a mapping, got {type(value).__name__}")
    return cast(dict[str, Any], value)


def _server_base_path(servers: Any) -> str:
    """Return the relative path prefix declared by ``servers[0].url``.

    OpenAPI resolves an operation's effective URL by *appending* the
    path-item key to the Server Object's ``url`` (OAS 3.1 §4.8.5: "The
    path is appended (no relative URL resolution) to the expanded URL
    from the Server Object's ``url`` field"). meho dispatches against the
    operator-configured target host, so only the **path** component of a
    *relative* server base is honoured -- it is folded into each op's
    path at ingest time (#1796) so the dispatch path stays unchanged.

    Returns the normalised base path (leading ``/``, no trailing ``/``)
    for a relative server url such as ``/api/v2``; returns ``""`` (no
    fold, today's behaviour) when:

    * ``servers`` is absent / empty / malformed,
    * the first server url is ``/`` or empty (a no-op base),
    * the first server url is **absolute** (has a scheme or authority) --
      an absolute base points at a spec-declared host, which meho does
      not dispatch against (SSRF / topology boundary, out of scope per
      #1796); only its path would be foldable and conflating the two is
      a footgun, so absolute bases are left entirely to the operator's
      target configuration.

    Only the first server entry is consulted: OpenAPI allows multiple
    servers for environment selection, but meho dispatches against one
    operator-configured target, so the first (primary) base is the one
    that pairs with it.
    """
    if not isinstance(servers, list) or not servers:
        return ""
    first = servers[0]
    if not isinstance(first, dict):
        return ""
    url = first.get("url")
    if not isinstance(url, str) or not url:
        return ""
    parsed = urlparse(url)
    if parsed.scheme or parsed.netloc:
        # Absolute URL (or protocol-relative ``//host/...``) -- out of
        # scope; the host is the operator's target, not the spec's.
        return ""
    base = parsed.path.rstrip("/")
    if not base or base == "/":
        return ""
    if not base.startswith("/"):
        base = "/" + base
    return base


def _fold_server_base(base: str, path: str) -> str:
    """Append an operation ``path`` to the relative server ``base``.

    ``base`` is the normalised output of :func:`_server_base_path`
    (leading ``/``, no trailing ``/``) or ``""``. Joins them into a
    single path-template with exactly one separator slash, collapsing
    the double slash that arises from ``base`` + a leading-``/`` ``path``
    (``"/api/v2"`` + ``"/version"`` -> ``"/api/v2/version"``). An empty
    ``base`` returns ``path`` unchanged (the no-server-base case).
    """
    if not base:
        return path
    if not path.startswith("/"):
        path = "/" + path
    return base + path


# OpenAPI 3.x operation-level keys other than the verbs. Used to skip
# ``parameters`` / ``summary`` / ``description`` while iterating verbs.
_VERBS = frozenset({"get", "post", "put", "patch", "delete", "head", "options", "trace"})

# Verbs the parser maps to ``safety_level="caution"`` by default.
# Anything outside this set + the ``dangerous`` set below falls into
# the ``safe`` bucket.
_CAUTION_VERBS = frozenset({"POST", "PUT", "PATCH"})
# A ``DELETE`` lands ``dangerous`` and also requires approval (#3827): it
# usually removes something that cannot be brought back, so it must wait for
# a second person on every seat, not run at once for a human operator.
_DANGEROUS_VERBS = frozenset({"DELETE"})

_SAFETY_LEVEL_RANK: dict[SafetyLevel, int] = {
    "safe": 0,
    "caution": 1,
    "dangerous": 2,
    "destructive": 3,
}

# Default HTTP timeouts for spec fetches. Specs sit behind CDN URLs
# and rarely take more than a couple of seconds; a 30 s ceiling keeps
# pathological cases from hanging an ingest.
_HTTP_TIMEOUT = httpx.Timeout(30.0, connect=10.0)

# Maximum number of redirect hops the spec fetcher will follow. Each hop
# is re-validated against the destination guard before the next request
# fires, so a chain longer than this cap is rejected with InvalidSpecError.
_MAX_REDIRECTS = 5

# Hard cap on spec response body size. OpenAPI specs for the largest VMware
# suites (vi-json.yaml) run to ~10 MB; 20 MB gives comfortable headroom
# while preventing a redirect to a large internal endpoint from exhausting
# pod memory.
_MAX_SPEC_BYTES = 20 * 1024 * 1024  # 20 MiB

#: Cap on the expanded node count of a YAML spec, per byte of input. YAML
#: anchors and aliases let a small file stand for a document with many
#: times more nodes once every alias is walked (the later full walks of
#: the ingest pipeline do not share them). A document without aliases
#: has at most one node per byte, so a cap of this many nodes per byte
#: never touches a real spec and bounds the walks to the size of the
#: file. Checked on the composed node graph, before any object is built
#: (:func:`_load_yaml_spec`).
_MAX_SPEC_NODES_PER_BYTE = 2

#: Cap on the expanded text of a YAML spec, in characters per byte of
#: input. The node cap above does not see one long text that an anchor
#: names and many aliases repeat: that is a few nodes, but every walk
#: and every stored row copies the whole text again. Without aliases the
#: text of a document is never longer than the file.
_MAX_SPEC_TEXT_CHARS_PER_BYTE = 2

#: Cap on the stored schema text of all operations of one spec, per byte
#: of the spec. Each operation stores its own copy of every shared schema
#: (``components.schemas``) its ``$ref`` pointers reach, so many small operations
#: that each name one large shared schema store it many times. The
#: largest public spec measured (Stripe, 612 operations) stores about 50
#: times its own size.
_MAX_STORED_SCHEMA_CHARS_PER_BYTE = 100

#: Upper limit on the stored schema text of all operations of one spec,
#: whatever its size: 1 GiB, about 2.5 times what the Stripe spec stores.
_MAX_STORED_SCHEMA_CHARS = 1024 * 1024 * 1024


# Content-Type prefixes the upstream-fetch path accepts as spec-shaped.
# OpenAPI specs are served as ``application/json`` (the modern default),
# ``application/x-yaml`` / ``application/yaml`` / ``text/yaml`` /
# ``text/x-yaml`` (YAML's wandering history of registered + provisional
# media types), or ``text/plain`` (the GitHub-raw fallback most CI specs
# end up on). Anything else -- ``text/html`` from a developer-portal
# landing page, ``application/octet-stream`` from a misconfigured host
# -- is rejected with :exc:`UpstreamNotSpecError` so the operator gets
# a structured 422 instead of an opaque YAML parse error at line 33.
_ACCEPTED_SPEC_CONTENT_TYPES: tuple[str, ...] = (
    "application/json",
    "application/yaml",
    "application/x-yaml",
    "text/yaml",
    "text/x-yaml",
    "text/plain",  # raw.githubusercontent.com serves YAML as text/plain
)


def detect_spec_format(content: bytes) -> str:
    """Return ``"json"`` if ``content`` looks like JSON, else ``"yaml"``.

    Sniffs the first non-whitespace byte: ``{`` or ``[`` → JSON;
    anything else → YAML. Cheap and reliable — both YAML and JSON
    serialised OpenAPI specs are tens of megabytes, and probing them
    fully would mean a wasted parse.

    Args:
        content: Raw spec bytes.

    Returns:
        ``"json"`` or ``"yaml"``.
    """
    for byte in content:
        if byte in (0x20, 0x09, 0x0A, 0x0D, 0xEF, 0xBB, 0xBF):  # ws + UTF-8 BOM bytes
            continue
        return "json" if byte in (0x7B, 0x5B) else "yaml"  # '{' or '['
    return "yaml"  # empty / whitespace-only document — YAML's parse error is clearer


def parse_openapi(
    spec_path_or_uri: str,
    *,
    spec_source: str | None = None,
    content: str | None = None,
) -> list[EndpointDescriptorProto]:
    """Parse an OpenAPI 3.0 or 3.1 spec into a list of
    :class:`EndpointDescriptorProto` rows.

    Args:
        spec_path_or_uri: ``https://`` URL pointing at the spec.
            Only the ``https`` scheme is accepted on the
            network-facing ingest path; non-``https`` URIs
            (including ``http://``, ``file://``, and bare paths)
            raise :exc:`InvalidSpecError`. The destination is
            validated against the SSRF guard in
            :func:`_assert_fetchable_remote_url` before any
            network connection is opened.
        spec_source: Optional logical-source tag (e.g.
            ``"spec:vcenter.yaml"``) injected into each row's
            ``tags`` so operators can distinguish rows when a single
            connector ingests multiple specs (vCenter merges
            ``vcenter.yaml`` and ``vi-json.yaml``).
        content: Optional inline spec text. When the CLI uploads it
            for a ``docs:`` / ``file://`` source, it is used verbatim
            instead of fetching *spec_path_or_uri*; the https-only SSRF
            guard then applies only to the no-content (URL) path.

    Returns:
        A list of :class:`EndpointDescriptorProto`. One entry per
        (method, path) operation; path-level / spec-level metadata
        is not represented here. Paths with no operations are
        silently skipped. A relative ``servers[].url`` base is folded
        into each op's ``path`` / ``op_id`` -- see
        :func:`_server_base_path` (#1796).

    Raises:
        InvalidSpecError: Document is not a mapping, lacks ``paths``,
            fails structural (metaschema) validation against the
            OpenAPI 3.0/3.1 Specification schema, the URI scheme is
            not ``https``, or the resolved destination is a
            private/loopback/link-local/reserved address.
        UnsupportedSpecError: Spec version is not 3.0.x / 3.1.x, the
            document references a cross-document ``$ref``, or a check of
            :func:`register_spec_path_refusal` refuses its paths.
        UpstreamNotSpecError: HTTP fetch succeeded (2xx) but the
            response's ``Content-Type`` declared a non-spec media type
            (e.g. ``text/html`` from a developer-portal landing page).
            Raised before any decoding so callers see a precise
            "upstream isn't a spec" diagnostic instead of an opaque
            YAML / JSON parse error.
        InvalidSchemaError: A local ``$ref`` points at a missing
            component, or a structurally unsupported shape is used.
        yaml.YAMLError: Malformed YAML — bubbles up from the loader.
        json.JSONDecodeError: Malformed JSON — bubbles up.
        httpx.HTTPError: HTTP fetch failure for URL inputs.
    """
    spec_bytes = _load_spec_bytes(spec_path_or_uri, content=content)
    return _project_spec_bytes_to_protos(spec_bytes, spec_source=spec_source)


def parse_openapi_with_provenance(
    spec_path_or_uri: str,
    *,
    spec_source: str | None = None,
    content: str | None = None,
    stored_uri: str | None = None,
) -> tuple[list[EndpointDescriptorProto], ParsedSpecProvenance]:
    """Parse a spec and return its operations **plus** its provenance.

    Same contract as :func:`parse_openapi` for the operations list; the
    second return value is a :class:`ParsedSpecProvenance` capturing the
    audit label, the ``sha256`` over the **raw bytes** (hashed at the
    trust boundary before any YAML/JSON decode, so it reflects exactly
    what arrived), and the ``fetched`` / ``inline`` / ``shipped`` origin.

    The register phase (#2291) calls this instead of :func:`parse_openapi`
    so it can persist a durable provenance row alongside the descriptor
    upserts. The bytes are loaded exactly once — no second fetch — so a
    remote spec is not pulled twice.

    Raises the same exceptions as :func:`parse_openapi`.
    """
    spec_bytes = _load_spec_bytes(spec_path_or_uri, content=content)
    provenance = ParsedSpecProvenance(
        # The caller's stored form when it gives one, so no mark is worked out again.
        uri=stored_uri or existing_stored_form(spec_path_or_uri),
        sha256=hashlib.sha256(spec_bytes).hexdigest(),
        origin=classify_spec_origin(spec_path_or_uri, content),
    )
    protos = _project_spec_bytes_to_protos(spec_bytes, spec_source=spec_source)
    return protos, provenance


#: A check that gets the paths of an API file and returns a refusal text or ``None``.
SpecPathRefusal = Callable[[Sequence[str]], str | None]

_SPEC_PATH_REFUSALS: list[SpecPathRefusal] = []


def register_spec_path_refusal(check: SpecPathRefusal) -> None:
    """Run *check* on the paths of every API file the parser reads.

    *check* gets each path of the file that has at least one operation,
    with the relative server base already in front. When it returns a
    text, the parser refuses the whole file with
    :exc:`UnsupportedSpecError` and that text. The dry run, the ingest and
    the start check of the shipped files all use this parser. Safe to call
    twice with the same check.
    """
    if check not in _SPEC_PATH_REFUSALS:
        _SPEC_PATH_REFUSALS.append(check)


def _refuse_spec_paths(paths: dict[str, Any], server_base: str) -> None:
    """Raise :exc:`UnsupportedSpecError` when a registered check refuses the paths."""
    folded = [
        _fold_server_base(server_base, key)
        for key, item in paths.items()
        if isinstance(key, str)
        and isinstance(item, dict)
        and any(verb in _VERBS and isinstance(op, dict) for verb, op in item.items())
    ]
    for check in _SPEC_PATH_REFUSALS:
        refusal = check(folded)
        if refusal is not None:
            raise UnsupportedSpecError(refusal)


def _project_spec_bytes_to_protos(
    spec_bytes: bytes,
    *,
    spec_source: str | None,
) -> list[EndpointDescriptorProto]:
    """Decode + validate + project raw spec bytes into descriptor protos.

    The shared core of :func:`parse_openapi` and
    :func:`parse_openapi_with_provenance`: everything after the raw
    bytes are in hand (so the sha256 can be taken over those same bytes
    before this runs).

    Raises:
        InvalidSpecError: Also when the file is nested too deep to read
            (Python's ``RecursionError`` in the decoder or a later step).
    """
    try:
        return _project_decoded_spec(
            _decode_spec(spec_bytes), spec_source=spec_source, spec_size=len(spec_bytes)
        )
    except RecursionError as exc:
        raise InvalidSpecError("OpenAPI document is nested too deep to read") from exc


def _project_decoded_spec(
    spec: dict[str, Any],
    *,
    spec_source: str | None,
    spec_size: int,
) -> list[EndpointDescriptorProto]:
    """Validate + project a decoded spec into descriptor protos.

    *spec_size* is the size of the spec file in bytes; it sets how much
    schema text the operations may store together
    (:class:`_StoredSchemaBudget`).
    """
    _validate_openapi_version(spec)
    _validate_openapi_structure(spec)

    paths = spec.get("paths")
    if paths is None:
        raise InvalidSpecError("OpenAPI document has no 'paths' key")
    if not isinstance(paths, dict):
        raise InvalidSpecError(f"'paths' must be a mapping, got {type(paths).__name__}")

    components = _require_spec_mapping(spec.get("components") or {}, "components")
    server_base = _server_base_path(spec.get("servers"))
    _refuse_spec_paths(paths, server_base)

    return list(
        _iter_operations(
            paths=paths,
            server_base=server_base,
            component_schemas=_require_spec_mapping(
                components.get("schemas") or {}, "components.schemas"
            ),
            component_parameters=_require_spec_mapping(
                components.get("parameters") or {}, "components.parameters"
            ),
            component_responses=_require_spec_mapping(
                components.get("responses") or {}, "components.responses"
            ),
            component_request_bodies=_require_spec_mapping(
                components.get("requestBodies") or {}, "components.requestBodies"
            ),
            spec_source=spec_source,
            budget=_StoredSchemaBudget(
                limit=min(spec_size * _MAX_STORED_SCHEMA_CHARS_PER_BYTE, _MAX_STORED_SCHEMA_CHARS)
            ),
        )
    )


@dataclass
class _StoredSchemaBudget:
    """How much schema text the operations of one spec may store together.

    Each operation stores its parameter and answer schemas with a copy of
    every shared schema their ``$ref`` pointers reach. The budget is spent as
    each operation is built, so a spec over it is refused at the first
    operation past the limit, before the rest are built.
    """

    limit: int
    used: int = 0

    def check(self, *, op_id: str, chars: int) -> None:
        """Refuse the spec if *chars* more characters would pass the limit."""
        if self.used + chars > self.limit:
            raise InvalidSpecError(
                f"{op_id}: the operations of this spec store more than {self.limit} "
                "characters of schema text (too many $ref copies of shared schemas "
                "for its size)"
            )

    def checker(self, op_id: str) -> Callable[[int], None]:
        """Return :meth:`check` for the operation *op_id*."""
        return lambda chars: self.check(op_id=op_id, chars=chars)

    def spend(self, *, op_id: str, chars: int) -> None:
        """Count *chars* of stored schema text; refuse the spec past the limit."""
        self.check(op_id=op_id, chars=chars)
        self.used += chars


def read_spec_info_version(spec_path_or_uri: str, *, content: str | None = None) -> str | None:
    """Return the spec's ``info.version`` string, or ``None`` if absent.

    Companion to :func:`parse_openapi` for the ingest pipeline's
    spec-vs-label cross-check (G0.9-T8). It is blocking and not light:
    it downloads and parses the whole spec, so async callers must run
    it in a worker thread (``asyncio.to_thread``). Loads the spec
    bytes the same way :func:`parse_openapi` does, decodes them, runs
    the supported-OpenAPI-version gate so callers don't need to
    re-validate, and returns ``info.version`` verbatim.

    Returning the raw string (rather than a parsed
    :class:`packaging.version.Version`) keeps this function spec-only;
    the pipeline layer handles PEP 440 parsing and the
    classification ladder against the operator-supplied label.

    Args:
        spec_path_or_uri: ``https://`` URL — same scheme constraint
            as :func:`parse_openapi`. The SSRF/destination guard in
            :func:`_assert_fetchable_remote_url` fires here too.
        content: Optional inline spec text, used verbatim when the CLI
            uploaded it for a ``docs:`` / ``file://`` source -- same
            semantics as :func:`parse_openapi`'s ``content``.

    Returns:
        The ``info.version`` string when present; ``None`` when
        ``info`` or ``info.version`` is missing or not a string. The
        cross-check at the pipeline layer treats ``None`` as "no
        cross-check possible" rather than as a mismatch, so older
        specs missing ``info.version`` keep ingesting under whatever
        operator label.

    Raises:
        InvalidSpecError: Document is not a mapping, URI scheme is not
            ``https``, or destination guard fires. Same shape
            :func:`parse_openapi` raises.
        UnsupportedSpecError: Spec version is not 3.0.x / 3.1.x — the
            same gate the parser enforces; surfaced here so callers
            can fail fast before touching ``info.version``.
        UpstreamNotSpecError: HTTP fetch succeeded but the response
            declared a non-spec media type. Same shape
            :func:`parse_openapi` raises; see that function's
            docstring for context.
        yaml.YAMLError: Malformed YAML — bubbles up from the loader.
        json.JSONDecodeError: Malformed JSON — bubbles up.
        httpx.HTTPError: HTTP fetch failure for URL inputs.
    """
    spec_bytes = _load_spec_bytes(spec_path_or_uri, content=content)
    spec = _decode_spec(spec_bytes)
    _validate_openapi_version(spec)
    info = spec.get("info")
    if not isinstance(info, dict):
        return None
    version = info.get("version")
    if not isinstance(version, str) or not version:
        return None
    return version


def _assert_fetchable_remote_url(url: str) -> None:
    """Validate that ``url`` is safe to fetch from the backplane's network position.

    Enforces two invariants before any socket is opened:

    1. **Scheme allowlist** — only ``https`` is permitted on the
       network-facing ingest path. ``http`` is rejected because it
       cannot protect the transport and is indistinguishable from a
       redirect-bypass target after a single 30x hop. ``file://``,
       bare paths, and every other scheme are rejected because no
       local-file read is reachable from the API/MCP-driven
       ``IngestRequest.uri``.

    2. **Destination guard** — the hostname is resolved via
       ``socket.getaddrinfo`` and every returned address is checked
       with :mod:`ipaddress`. Any candidate that is not globally
       routable (``not is_global``), private, loopback, link-local,
       ULA, unspecified, multicast, or otherwise reserved triggers
       immediate rejection. This covers at minimum ``127.0.0.0/8``,
       ``10.0.0.0/8``, ``172.16.0.0/12``, ``192.168.0.0/16``,
       ``169.254.0.0/16`` (cloud metadata), ``100.64.0.0/10``
       (carrier-grade NAT), ``::1``, ``fc00::/7``, ``fe80::/10``.

    The same check is called for every redirect hop in
    :func:`_load_spec_bytes` so a benign-looking initial host cannot
    30x-redirect the fetcher into an internal address.

    Args:
        url: The full URL to validate (scheme + host + path).

    Raises:
        InvalidSpecError: Scheme is not ``https``, the hostname is
            absent or unresolvable, or any resolved address is
            non-public. The scheme + non-public rejections name the
            inline ``file:///`` / ``docs:`` on-ramp
            (:data:`_INLINE_SPEC_ONRAMP_REMEDIATION`) so an operator
            with an internal-only spec can self-serve; the message
            stays path-free (no resolved IP / hostname echoed) so the
            response is not a network-topology oracle for the caller.
    """
    try:
        parsed = urlparse(url)
        web_url(url)
    except ValueError as exc:
        raise UnreadableSpecAddressError from exc
    if parsed.scheme != "https":
        raise InvalidSpecError(
            f"spec URI must use the https scheme; got {parsed.scheme!r}. "
            f"{_INLINE_SPEC_ONRAMP_REMEDIATION}."
        )
    hostname = parsed.hostname
    if not hostname:
        raise InvalidSpecError("spec URI must include a hostname")
    _screen_fetch_host(hostname)


def _screen_fetch_host(hostname: str) -> list[str]:
    """Resolve *hostname* and return the public addresses it may be fetched at.

    The destination screen shared by :func:`_assert_fetchable_remote_url`
    (which discards the result — it only needs the raise) and
    :func:`_pin_fetch_addresses` (the pinning transport's connect-time
    resolver, which dials one of the returned addresses). Resolving once
    and connecting to that same answer is what closes the check/use gap:
    without pinning, httpx re-resolves the name at connect time and a
    resolver that has since moved the name into private space is followed.

    Fails **closed**, unlike the target guard: an unresolvable name is
    rejected here (the ingest path has no split-horizon fail-open case),
    and there is no allowlist — the fetch path is public-https-only. Every
    resolved address must be public; any candidate that is not globally
    routable (``not is_global``, which also covers carrier-grade NAT
    ``100.64.0.0/10``) or is private / loopback / link-local / ULA /
    unspecified / multicast / reserved rejects the whole fetch. The
    explicit classes stay next to ``is_global`` because global-scope
    multicast reports ``is_global=True``. The message stays path-free (no
    resolved IP echoed) so the response is not a network-topology oracle.

    Raises:
        InvalidSpecError: The hostname is unresolvable, resolves to no
            addresses, resolves to an unrecognised address format, or any
            resolved address is non-public.
    """
    try:
        addr_infos = socket.getaddrinfo(hostname, None, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise InvalidSpecError("spec URI hostname could not be resolved") from exc
    if not addr_infos:
        raise InvalidSpecError("spec URI hostname resolved to no addresses")
    addresses: list[str] = []
    for _family, _type, _proto, _canonname, sockaddr in addr_infos:
        raw_ip = sockaddr[0]
        try:
            addr = ipaddress.ip_address(raw_ip)
        except ValueError as exc:
            raise InvalidSpecError("spec URI resolved to an unrecognised address format") from exc
        if (
            not addr.is_global
            or addr.is_private
            or addr.is_loopback
            or addr.is_link_local
            or addr.is_reserved
            or addr.is_multicast
            or addr.is_unspecified
        ):
            raise InvalidSpecError(
                "spec URI resolves to a non-public address; remote fetch "
                f"refused. {_INLINE_SPEC_ONRAMP_REMEDIATION}."
            )
        addresses.append(str(addr))
    return addresses


def _pin_fetch_addresses(host: str) -> list[str]:
    """Connect-time destination screen for the spec-fetch pinning transport.

    Passed to :func:`build_pinned_sync_transport` so the fetch client's
    ``connect_tcp`` screens the host it is about to dial and connects only
    to a validated address from that same resolution — for the initial
    fetch and every redirect hop that opens a fresh connection. Delegates
    to :func:`_screen_fetch_host`, so it raises :class:`InvalidSpecError`
    on a non-public / unresolvable answer; httpx's transport exception
    mapping re-raises that unmapped type unchanged, so it surfaces from
    the fetch exactly like the pre-fetch guard's rejection.
    """
    return _screen_fetch_host(host)


def _load_spec_bytes(spec_path_or_uri: str, content: str | None = None) -> bytes:
    """Resolve a spec source to raw bytes: uploaded content, or an https fetch.

    When *content* is provided, it is the inline spec text the CLI
    uploaded for a ``docs:`` / ``file://`` source (so no local path or
    non-https scheme reaches the backend). It is used verbatim -- capped
    at :data:`_MAX_SPEC_BYTES`, no fetch, no scheme guard -- and
    *spec_path_or_uri* serves only as the audit label.

    Without *content*, *spec_path_or_uri* must be an ``https://`` URL: a
    bare ``docs:`` shorthand (normally expanded CLI-side) is rejected
    with :exc:`UnsupportedSpecError`, and the fetch + every other scheme
    check is delegated to :func:`_fetch_spec_bytes`.

    Raises:
        InvalidSpecError: Non-https scheme, destination guard fires, or
            the uploaded content / fetched body exceeds the size cap.
        UnsupportedSpecError: Bare ``docs:`` shorthand reached the
            backend unexpanded.
        UpstreamNotSpecError: 2xx fetch with a non-spec ``Content-Type``.
        httpx.HTTPError: Network-level fetch failure.
    """
    if content is not None:
        # The CLI uploads the resolved bytes for ``docs:`` / ``file://``
        # sources so no local path or non-https scheme reaches the
        # backend; use them verbatim (still size-capped) and skip the
        # fetch + scheme guard.
        raw = content.encode("utf-8")
        if len(raw) > _MAX_SPEC_BYTES:
            raise InvalidSpecError(
                f"spec content exceeds the {_MAX_SPEC_BYTES // (1024 * 1024)} MiB size limit"
            )
        return raw
    if spec_path_or_uri.lower().startswith("docs:"):
        # The ``docs:<connector-id>/<file>`` shorthand is a CLI-side
        # convenience the CLI expands to a real URI against
        # ``$CLAUDE_RDC_DOCS`` before the request reaches the backend,
        # which has no docs root of its own. A bare ``docs:`` URI that
        # survives to here was never expandable; reject it as an
        # unsupported scheme that names the remedy rather than letting
        # it fall through to the https guard and surface as a generic
        # scheme error.
        raise UnsupportedSpecError(
            f"the 'docs:' spec-source scheme is not resolvable by the "
            f"backplane (got {existing_stored_form(spec_path_or_uri)!r}); it is a CLI-side "
            f"shorthand the CLI expands against $CLAUDE_RDC_DOCS before "
            f"the request reaches the backend. Set $CLAUDE_RDC_DOCS so "
            f"the CLI resolves it, or pass an 'https://' spec URI.",
        )
    return _fetch_spec_bytes(spec_path_or_uri)


def _fetch_spec_bytes(spec_path_or_uri: str) -> bytes:
    """Fetch + size-cap the spec body from an ``https://`` URL.

    Only ``https://`` is accepted: the destination is validated via
    :func:`_assert_fetchable_remote_url` before any socket opens, and
    again after every redirect hop, so a 30x chain cannot escape the
    public-IP constraint by routing through a benign-looking host.

    After a 2xx response the ``Content-Type`` is inspected against the
    spec allow-list; a non-spec media type raises
    :exc:`UpstreamNotSpecError`. The body is streamed and capped at
    :data:`_MAX_SPEC_BYTES` (20 MiB) so a redirect to a large internal
    endpoint cannot exhaust pod memory.

    Raises:
        InvalidSpecError: Scheme is not ``https``, destination guard
            fires (private/loopback/link-local/reserved IP), or the
            response body exceeds the size cap.
        UpstreamNotSpecError: 2xx response with a non-spec ``Content-Type``.
        httpx.HTTPStatusError: Non-2xx HTTP response.
        httpx.HTTPError: Network-level fetch failure.

    The text of each error names only the stored form of an address
    (:func:`existing_stored_form`), also of a redirect target.
    """
    try:
        return _download_spec_bytes(spec_path_or_uri)
    except httpx.HTTPStatusError as exc:
        # ``from None``: the text of the original error holds the full address.
        raise httpx.HTTPStatusError(
            _status_error_text(exc), request=exc.request, response=exc.response
        ) from None
    except (httpx.InvalidURL, UnreadableSpecAddressError):
        raise InvalidSpecError("spec URI is not a valid web address") from None
    except httpx.RemoteProtocolError:
        # The library's text can repeat the other server's redirect target.
        address = existing_stored_form(spec_path_or_uri)
        raise httpx.RemoteProtocolError(
            f"the answer of the server for url '{address}' broke the HTTP rules"
        ) from None


def _status_error_text(exc: httpx.HTTPStatusError) -> str:
    """The text of a non-2xx answer: the stored address, the code and its standard phrase.

    The reason text of the other server is never used: it can repeat a part
    of the query.
    """
    code = exc.response.status_code
    kind = "Redirect response" if code < 400 else "Client error" if code < 500 else "Server error"
    address = existing_stored_form(str(exc.request.url))
    return f"{kind} '{code} {httpx.codes.get_reason_phrase(code)}' for url '{address}'"


def _download_spec_bytes(spec_path_or_uri: str) -> bytes:
    """Download the spec body; the body of :func:`_fetch_spec_bytes`."""
    _assert_fetchable_remote_url(spec_path_or_uri)

    current_url = spec_path_or_uri
    # Pin the fetch to a guard-validated address at the socket boundary
    #: the guard above (and per redirect
    # hop below) screens the name, but httpx would otherwise re-resolve it
    # at connect time. The pinning transport re-screens inside
    # ``connect_tcp`` and dials only an address from that same resolution,
    # so a resolver that changes its answer between the screen and the
    # connect cannot steer the fetch at a private address. TLS SNI + cert
    # verification and the ``Host:`` header keep the original hostname.
    transport = build_pinned_sync_transport(_pin_fetch_addresses)
    with httpx.Client(timeout=_HTTP_TIMEOUT, follow_redirects=False, transport=transport) as client:
        for _ in range(_MAX_REDIRECTS + 1):
            # Stream rather than buffer: ``client.get`` reads the whole
            # body into memory before the size cap below can fire, which
            # defeats the memory-exhaustion guard. ``stream`` lets the cap
            # abort the read mid-flight; the ``with`` block closes the
            # socket on the redirect ``continue``, the over-cap ``raise``,
            # and the success ``return`` alike.
            with client.stream("GET", web_url(current_url)) as response:
                if response.has_redirect_location:
                    # Resolve relative / protocol-relative Location headers
                    # against the current URL so a valid 30x to a relative
                    # path isn't rejected by the https-only guard.
                    try:
                        next_url = urljoin(current_url, str(response.headers["location"]))
                    except ValueError as exc:
                        raise UnreadableSpecAddressError from exc
                    # Re-validate the (now absolute) redirect target before
                    # following it so a 30x to a private IP is rejected here,
                    # before a socket opens to it.
                    _assert_fetchable_remote_url(next_url)
                    current_url = next_url
                    continue
                response.raise_for_status()
                _reject_non_spec_content_type(
                    upstream_url=existing_stored_form(spec_path_or_uri),
                    content_type=response.headers.get("content-type"),
                )
                _reject_stacked_spec_codings(response)
                _reject_oversize_content_length(response)
                # Count the bytes on the wire before httpx decodes them, and
                # cap the decoded size as it streams in, so neither a large
                # body nor a small compressed one can exhaust pod memory.
                if not isinstance(response.stream, httpx.SyncByteStream):
                    raise RuntimeError("a sync client returned an async response stream")
                response.stream = _WireCappedSpecStream(response.stream)
                chunks: list[bytes] = []
                total = 0
                for chunk in response.iter_bytes(chunk_size=65536):
                    total += len(chunk)
                    if total > _MAX_SPEC_BYTES:
                        raise InvalidSpecError(
                            f"spec response exceeds the {_MAX_SPEC_BYTES // (1024 * 1024)} MiB"
                            " size limit"
                        )
                    chunks.append(chunk)
                return b"".join(chunks)
        raise InvalidSpecError(f"spec URI followed more than {_MAX_REDIRECTS} redirects")


#: A content coding name MEHO shows from the other server's header.
_SAFE_CODING = re.compile(r"[a-z0-9.+-]{1,32}")


def _reject_stacked_spec_codings(response: httpx.Response) -> None:
    """Refuse a spec answer that names more than one ``Content-Encoding``.

    httpx decodes every layer of one wire chunk in a single step, before
    the size cap can run. One gzip layer expands a 64 KiB chunk to about
    64 MiB at most; two layers multiply that again. So MEHO accepts at
    most one coding, the same rule the connector answers follow.
    """
    codings = [
        coding
        for value in response.headers.get_list("content-encoding", split_commas=True)
        if (coding := value.strip().lower()) not in ("", "identity")
    ]
    if len(codings) > 1:
        # Only a short plain coding name of the other server's header is shown.
        shown = ", ".join(c if _SAFE_CODING.fullmatch(c) else "unknown" for c in codings[:5])
        raise InvalidSpecError(
            f"spec response names {len(codings)} content codings ({shown}); "
            "MEHO accepts at most one"
        )


def _reject_oversize_content_length(response: httpx.Response) -> None:
    """Refuse a spec answer whose ``Content-Length`` is over the size cap.

    The body is not read at all then. A missing or wrong length is left
    to the cap on bytes on the wire (:class:`_WireCappedSpecStream`).
    """
    length = response.headers.get("content-length", "").strip()
    if re.fullmatch(r"[0-9]{1,20}", length) and int(length) > _MAX_SPEC_BYTES:
        raise InvalidSpecError(
            f"spec response exceeds the {_MAX_SPEC_BYTES // (1024 * 1024)} MiB size limit"
            " (Content-Length)"
        )


class _WireCappedSpecStream(httpx.SyncByteStream):
    """Count the raw wire bytes of a spec answer and stop past the size cap.

    It sits under :meth:`~httpx.Response.iter_bytes`, so each raw chunk is
    counted before httpx decodes it, also a chunk that decodes to nothing.
    """

    def __init__(self, inner: httpx.SyncByteStream) -> None:
        self._inner = inner

    def __iter__(self) -> Iterator[bytes]:
        total = 0
        for chunk in self._inner:
            total += len(chunk)
            if total > _MAX_SPEC_BYTES:
                raise InvalidSpecError(
                    f"spec response exceeds the {_MAX_SPEC_BYTES // (1024 * 1024)} MiB"
                    " size limit on bytes on the wire"
                )
            yield chunk

    def close(self) -> None:
        self._inner.close()


#: A media type MEHO shows from the other server's ``Content-Type``.
_SAFE_MEDIA_TYPE = re.compile(r"[a-z0-9.+-]+/[a-z0-9.+-]+")


def _reject_non_spec_content_type(
    *,
    upstream_url: str,
    content_type: str | None,
) -> None:
    """Raise :exc:`UpstreamNotSpecError` when ``content_type`` is not spec-shaped.

    The check is intentionally a prefix match against
    :data:`_ACCEPTED_SPEC_CONTENT_TYPES` -- servers tack
    ``; charset=utf-8`` (or stricter media-type parameters) onto the
    base type, and the parameters are irrelevant to "is this YAML/JSON".

    A missing header (``content_type is None``) is treated as non-spec
    -- every legitimate spec host (raw.githubusercontent.com, vendor
    appliances) sets the header, and the alternative is silently
    accepting the HTML developer-portal pages that motivated this
    check.
    """
    if content_type is None:
        raise UpstreamNotSpecError(upstream_url=upstream_url, content_type=None)
    # Lowercase before prefix check so ``Content-Type: TEXT/HTML`` is
    # caught the same as ``text/html``; HTTP media types are
    # case-insensitive per RFC 9110 §8.3.1.
    normalized = content_type.lower().split(";", 1)[0].strip()
    if not any(normalized == accepted for accepted in _ACCEPTED_SPEC_CONTENT_TYPES):
        # Only a strict type/subtype of the other server's header is shown.
        shown = normalized if _SAFE_MEDIA_TYPE.fullmatch(normalized) else "unknown"
        raise UpstreamNotSpecError(upstream_url=upstream_url, content_type=shown)


def _decode_spec(content: bytes) -> dict[str, Any]:
    """Decode raw spec bytes into a Python dict.

    Picks YAML or JSON by sniffing the first non-whitespace byte
    (:func:`detect_spec_format`). YAML parsing uses the C loader
    when available; JSON parsing uses stdlib.

    Raises:
        InvalidSpecError: Root document isn't a mapping, the document is
            nested too deep to read (``RecursionError``), or a value cannot
            be read (a number with more digits than Python reads).
        yaml.YAMLError: Malformed YAML.
        json.JSONDecodeError: Malformed JSON.
    """
    fmt = detect_spec_format(content)
    try:
        parsed: Any = json.loads(content) if fmt == "json" else _load_yaml_spec(content)
    except RecursionError as exc:
        raise InvalidSpecError("OpenAPI document is nested too deep to read") from exc
    except (json.JSONDecodeError, InvalidSpecError):
        raise
    except ValueError as exc:
        raise InvalidSpecError(f"OpenAPI document has a value that cannot be read: {exc}") from exc
    if not isinstance(parsed, dict):
        raise InvalidSpecError(
            f"OpenAPI document must parse to a mapping, got {type(parsed).__name__}"
        )
    return parsed


def _load_yaml_spec(content: bytes) -> Any:
    """Parse YAML spec bytes, refusing a document that expands past the node cap.

    The parse runs in two steps on purpose. The loader first composes
    the node graph, where every anchor is one node and every alias a
    reference to it, so the graph is never larger than the input. The
    expanded size is checked on that graph, and only then are the nodes
    turned into Python objects. Checking after the objects exist would
    be too late: a ``<<`` merge key copies every merged entry into the
    mapping during that step, so a chain of merge aliases can grow
    without bound there, and the duplicate keys collapse in the
    finished ``dict``, hiding the growth from a check on the result.

    Raises:
        InvalidSpecError: The expanded document is over the cap.
        yaml.YAMLError: Malformed YAML.
    """
    loader = _SpecYamlLoader(io.BytesIO(content))
    try:
        node = loader.get_single_node()
        if node is None:
            return None
        _assert_expanded_size(
            node,
            max_nodes=len(content) * _MAX_SPEC_NODES_PER_BYTE,
            max_text_chars=len(content) * _MAX_SPEC_TEXT_CHARS_PER_BYTE,
        )
        return loader.construct_document(node)
    finally:
        loader.dispose()


def _scalar_chars(node: yaml.Node) -> int:
    """Return the length of a scalar node's text, or 0 for any other node."""
    return len(node.value) if isinstance(node, yaml.ScalarNode) else 0


def _child_nodes(node: yaml.Node) -> Iterator[yaml.Node]:
    """Yield the direct children of a composed YAML node, keys and values alike."""
    if isinstance(node, yaml.MappingNode):
        for key_node, value_node in node.value:
            yield key_node
            yield value_node
    elif isinstance(node, yaml.SequenceNode):
        yield from node.value


def _assert_expanded_size(root: yaml.Node, *, max_nodes: int, max_text_chars: int) -> None:
    """Refuse a composed YAML graph that is too large once expanded.

    Too large means more than *max_nodes* nodes, or more than
    *max_text_chars* characters of text in all its scalars together.

    Walks the graph the way the ingest pipeline will walk the result:
    every alias is visited again at each place it is used, and every
    entry a ``<<`` merge key would copy in is visited too, so the count
    is never below the size the constructor would build. The walk is a
    depth-first descent that keeps one child iterator per level of the
    current path instead of queuing children, and it counts a node the
    moment it is entered, so the memory the check itself holds stays
    bounded by *max_nodes* whatever the document holds. An alias that
    points back at one of its own ancestors is refused outright: such a
    document never finishes expanding, so no cap would let it through.

    Raises:
        InvalidSpecError: The expanded document is over a cap, or an
            alias refers to a node that contains it.
    """
    count = 1
    text_chars = _scalar_chars(root)
    on_path: set[int] = {id(root)}
    path: list[tuple[yaml.Node, Iterator[yaml.Node]]] = [(root, _child_nodes(root))]
    while path:
        node, children = path[-1]
        child = next(children, None)
        if child is None:
            path.pop()
            on_path.discard(id(node))
            continue
        if id(child) in on_path:
            raise InvalidSpecError("spec contains a recursive YAML alias (a node refers to itself)")
        count += 1
        if count > max_nodes:
            raise InvalidSpecError(
                f"spec expands to more than {max_nodes} nodes (too many YAML aliases for its size)"
            )
        text_chars += _scalar_chars(child)
        if text_chars > max_text_chars:
            raise InvalidSpecError(
                f"spec expands to more than {max_text_chars} characters of text "
                "(too many YAML aliases for its size)"
            )
        on_path.add(id(child))
        path.append((child, _child_nodes(child)))


def _validate_openapi_version(spec: dict[str, Any]) -> None:
    """Confirm the spec carries a supported ``openapi`` version string.

    OpenAPI 3.0.x and 3.1.x are supported. Swagger 2.0 specs declare
    ``swagger: "2.0"`` (no ``openapi`` key) and are rejected with an
    actionable :exc:`UnsupportedSpecError` that names the conversion
    path (a 2.0-only surface such as Harbor 2.x's ``swagger.yaml`` is
    onboarded through the CLI, which converts it to OpenAPI 3 locally).
    Newer specs with future major versions raise the same error type
    without the conversion remedy.
    """
    if "swagger" in spec:
        version = spec.get("swagger", "<missing>")
        raise UnsupportedSpecError(
            f"Swagger 2.0 specs are not ingestible directly (document declares "
            f"swagger={version!r}); {_SWAGGER_2_CONVERSION_REMEDIATION}"
        )
    raw_version = spec.get("openapi")
    if not isinstance(raw_version, str):
        raise InvalidSpecError("OpenAPI document must declare a string 'openapi' version")
    if not _SUPPORTED_OPENAPI_RE.match(raw_version):
        raise UnsupportedSpecError(
            f"OpenAPI version {raw_version!r} is not supported (expected 3.0.x or 3.1.x)"
        )


@functools.cache
def _metaschema_validator(version: str) -> _JsonSchemaValidator:
    """The ``jsonschema`` validator of the OpenAPI *version* metaschema.

    Built here, not taken from ``openapi_spec_validator``: that package
    switches to ``jsonschema-rs`` when it is installed, and its errors have
    another shape (no ``json_path``, a ``ValueError`` on a number key).
    """
    schema = _oas31_schema if version == "3.1" else _oas30_schema
    return _validator_for(schema)(schema)


def _validate_openapi_structure(spec: dict[str, Any]) -> None:
    """Refuse a 3.x document that violates the official OpenAPI metaschema.

    Runs *after* :func:`_validate_openapi_version`, so the version string
    is already known to be ``3.0.x`` / ``3.1.x`` and the matching
    metaschema can be selected (3.1 carries the jsonSchemaDialect-aware
    2020-12 schema; 3.0 the draft-04-based one). Validation is
    **metaschema-only**: the document is checked against the JSON Schema
    that defines a legal OpenAPI object, not the library's optional
    semantic add-ons (duplicate-operationId, unresolvable-path-parameter,
    extra-parameter). Those add-ons routinely flag legal-but-untidy vendor
    specs, and this gate's job is structural validity, not a linter — a
    published 950-operation spec must not be refused because two operations
    share a tag or an operation omits an ``operationId``.

    The first (most-relevant) violation is surfaced via
    :func:`jsonschema.exceptions.best_match` so the operator gets one
    actionable location instead of a wall of cascading errors, named by
    its JSON path (e.g. ``$.paths['/pets'].get.responses``). Raised as
    :class:`InvalidSpecError` — the version-independent structural-fault
    family — so it flows through the existing ``invalid_spec`` envelope on
    every transport (REST 400, MCP ``-32602``, async-job ``error``) with
    no new typed field. Because the gate lives at parse, the ``dry_run``
    and effectful ingest legs refuse an invalid spec identically.

    The parser's deliberate tolerant-skip of *sub-document* junk
    (non-dict path items / operations, empty path items) is unaffected:
    those shapes are still legal per the metaschema and are handled
    downstream in :func:`_iter_operations`; only genuine metaschema
    violations (``paths`` as a list, a non-object ``responses``, a missing
    required field) are refused here.
    """
    validator = _metaschema_validator("3.1" if spec.get("openapi", "").startswith("3.1") else "3.0")
    try:
        error: _JsonSchemaValidationError | None = _best_schema_error(validator.iter_errors(spec))
    except TypeError as exc:
        # jsonschema matches key patterns with ``re.search``, which raises on
        # a key that is not text: YAML reads an unquoted ``200:`` as a number.
        raise InvalidSpecError(
            "OpenAPI document has a key that is not text, for example an unquoted "
            "response code like `200:`. Put the key in quotes (`'200':`) and import again."
        ) from exc
    if error is None:
        return
    raise InvalidSpecError(
        f"OpenAPI document fails structural (metaschema) validation at "
        f"{error.json_path}: {error.message}. Fix the document so it conforms "
        f"to the OpenAPI Specification schema for its declared version, then "
        f"re-ingest. See docs/codebase/error-message-shape.md."
    )


def _iter_operations(
    *,
    paths: dict[str, Any],
    server_base: str,
    component_schemas: dict[str, Any],
    component_parameters: dict[str, Any],
    component_responses: dict[str, Any],
    component_request_bodies: dict[str, Any],
    spec_source: str | None,
    budget: _StoredSchemaBudget,
) -> Iterable[EndpointDescriptorProto]:
    """Yield one :class:`EndpointDescriptorProto` per (method, path).

    ``server_base`` is the normalised relative server-base path (e.g.
    ``/api/v2``, or ``""`` for none) from :func:`_server_base_path`; it
    is folded into each operation's path so the persisted ``path`` /
    ``op_id`` carry the full template the dispatcher puts on the wire
    (#1796).
    """
    for path_template, path_item in paths.items():
        if not isinstance(path_item, dict):
            # A non-dict ``paths.<path>`` value is malformed per the
            # OpenAPI spec. Skip rather than abort the whole ingest;
            # T4's review queue will surface partial-spec issues.
            continue
        path_level_params = path_item.get("parameters") or []
        if not isinstance(path_level_params, list):
            raise InvalidSchemaError(
                f"paths.{path_template}.parameters must be a list, "
                f"got {type(path_level_params).__name__}"
            )
        for verb, operation in path_item.items():
            if verb not in _VERBS:
                continue
            if not isinstance(operation, dict):
                continue
            yield _build_proto(
                method=verb.upper(),
                path=_fold_server_base(server_base, path_template),
                operation=operation,
                path_level_params=path_level_params,
                component_schemas=component_schemas,
                component_parameters=component_parameters,
                component_responses=component_responses,
                component_request_bodies=component_request_bodies,
                spec_source=spec_source,
                budget=budget,
            )


def _json_chars(value: object, *, check: Callable[[int], None], depth: int = 3) -> int:
    """Return the length of ``json.dumps(value)``, encoding it in parts.

    A mapping is measured entry by entry, *depth* levels down: an
    operation schema, its ``properties`` and ``components``, and each
    parameter or shared schema in them. So no single JSON text is longer
    than one parameter or one shared schema, even when an operation
    repeats a large shared schema in many parameters. *check* gets the
    running length after each part and raises to stop early.
    """
    if not isinstance(value, dict) or not value or depth == 0:
        chars = len(json.dumps(value))
        check(chars)
        return chars
    # The braces, and ", " between entries.
    chars = 2 + 2 * (len(value) - 1)
    for key, item in value.items():
        # The key text and ": " (``{key: null}`` encodes the key the same
        # way, and refuses a key JSON cannot hold).
        chars += len(json.dumps({key: None})) - 6
        chars += _json_chars(item, check=_after(check, chars), depth=depth - 1)
    return chars


def _after(check: Callable[[int], None], done: int) -> Callable[[int], None]:
    """Return *check* for a part that starts after *done* measured characters."""
    return lambda n: check(done + n)


def _assert_json_serializable(
    *, op_id: str, field: str, schema: object, check: Callable[[int], None]
) -> int:
    """Fail closed at parse time when a proto schema can't be JSON-encoded.

    Returns the length of the JSON text, so the caller can count it
    against the spec's :class:`_StoredSchemaBudget`. *check* gets the
    running length as the text is measured (:func:`_json_chars`), so a
    schema over the budget is refused before all of it is encoded.

    ``parameter_schema`` / ``response_schema`` are persisted verbatim
    into the JSON(B) descriptor columns, so a value stdlib ``json.dumps``
    rejects — a ``datetime`` from an unquoted YAML timestamp, ``bytes``
    from a ``!!binary`` example — crashes ``session.flush()`` with an
    opaque ``StatementError`` on the effectful ingest leg while the
    parse-only ``dry_run`` leg green-lights the very same spec. Both legs
    funnel through this proto-build boundary, so raising here makes them
    fail identically, at parse time, with a structured
    :class:`InvalidSchemaError` rather than a late DB-layer crash on one
    leg and a false green on the other.
    """
    try:
        return _json_chars(schema, check=check)
    except InvalidSpecError:
        raise
    except (TypeError, ValueError) as exc:
        raise InvalidSchemaError(
            f"{op_id}: {field} carries a value that is not JSON-serializable "
            f"({exc}); quote scalar example values (dates, timestamps, binary) "
            f"so they persist as the strings the spec author wrote"
        ) from exc


def _assert_parameter_schema_standalone(
    *,
    op_id: str,
    parameter_schema: dict[str, object],
) -> None:
    """Fail closed when the stored ``parameter_schema`` cannot self-resolve.

    The ingest-time lint for #3095: every schema-position ``$ref`` in
    the final stored document must resolve as a JSON Pointer into that
    same document, because that is exactly — and only — what the
    dispatcher's jsonschema validator can do at call time. A descriptor
    that fails this check could never validate any input; every
    dispatch would return ``invalid_op_schema``. The component-closure
    bundling in :func:`_build_parameter_schema` makes real vendor specs
    pass; what this catches is the residue (absolute ``#/$defs/...``
    pointers into a component's own document, ``$anchor``-style plain
    fragments, hand-mutated specs). Fail posture, not warn: like
    :func:`_assert_json_serializable`, both the ``dry_run`` and the
    effectful ingest legs funnel through this proto-build boundary, so
    they refuse the dead-on-arrival descriptor identically at parse
    time instead of shipping an op that fails on first use.
    """
    unresolvable = _find_unresolvable_local_refs(parameter_schema)
    if unresolvable:
        refs = ", ".join(repr(ref) for ref in unresolvable)
        raise InvalidSchemaError(
            f"{op_id}: parameter_schema contains $ref pointers that do not "
            f"resolve within the stored schema document ({refs}); the "
            f"descriptor could never validate params at dispatch. Define the "
            f"referenced components in the spec, or rewrite the refs as "
            f"#/components/schemas/* pointers the parser can bundle."
        )


def _build_proto(
    *,
    method: str,
    path: str,
    operation: dict[str, Any],
    path_level_params: list[Any],
    component_schemas: dict[str, Any],
    component_parameters: dict[str, Any],
    component_responses: dict[str, Any],
    component_request_bodies: dict[str, Any],
    spec_source: str | None,
    budget: _StoredSchemaBudget,
) -> EndpointDescriptorProto:
    """Assemble a single :class:`EndpointDescriptorProto`."""
    op_params = operation.get("parameters") or []
    if not isinstance(op_params, list):
        raise InvalidSchemaError(
            f"paths.{path}.{method.lower()}.parameters must be a list, "
            f"got {type(op_params).__name__}"
        )

    op_id = f"{method}:{path}"
    parameter_schema = _build_parameter_schema(
        path=path,
        method=method,
        op_id=op_id,
        budget=budget,
        path_level_params=path_level_params,
        op_level_params=op_params,
        request_body=operation.get("requestBody"),
        component_schemas=component_schemas,
        component_parameters=component_parameters,
        component_request_bodies=component_request_bodies,
    )
    response_schema = _extract_response_schema(
        responses=operation.get("responses") or {},
        component_schemas=component_schemas,
        component_responses=component_responses,
    )

    raw_tags = operation.get("tags")
    if raw_tags is None:
        tags: list[str] = []
    elif isinstance(raw_tags, list):
        tags = [t for t in raw_tags if isinstance(t, str)]
    else:
        # ``tags: "admin"`` would otherwise be iterated as characters
        # by the list comprehension. Fail fast so the spec-author /
        # operator sees the mistake at ingest time rather than after
        # the rows are persisted.
        raise InvalidSchemaError(
            f"paths.{path}.{method.lower()}.tags must be a list, got {type(raw_tags).__name__}"
        )
    if spec_source is not None:
        tags.append(spec_source)

    stored_chars = _assert_json_serializable(
        op_id=op_id,
        field="parameter_schema",
        schema=parameter_schema,
        check=budget.checker(op_id),
    )
    if response_schema is not None:
        _bundle_response_components(response_schema, component_schemas)
        stored_chars += _assert_json_serializable(
            op_id=op_id,
            field="response_schema",
            schema=response_schema,
            check=_after(budget.checker(op_id), stored_chars),
        )
    budget.spend(op_id=op_id, chars=stored_chars)
    _assert_parameter_schema_standalone(op_id=op_id, parameter_schema=parameter_schema)

    operation_id = _optional_string(operation.get("operationId"))
    safety_level, requires_approval = default_safety_posture(
        method, path=path, operation_id=operation_id
    )

    return EndpointDescriptorProto(
        op_id=op_id,
        method=method,
        path=path,
        summary=_optional_string(operation.get("summary")),
        description=_optional_string(operation.get("description")),
        tags=tags,
        parameter_schema=parameter_schema,
        response_schema=response_schema,
        safety_level=safety_level,
        requires_approval=requires_approval,
        deletes_at_import=method == "DELETE"
        or _has_destructive_action_hint(operation_id=operation_id, path=path),
    )


def _optional_string(value: Any) -> str | None:
    """Coerce a possibly-empty spec field to ``str | None``."""
    if value is None:
        return None
    if not isinstance(value, str):
        return None
    return value or None


def default_safety_posture(
    method: str, *, path: str, operation_id: str | None = None
) -> tuple[SafetyLevel, bool]:
    """Return the parser's ``(safety_level, requires_approval)`` for one operation.

    The verb heuristic sets the level. A ``DELETE`` (#3827), a destructive
    action name (``Destroy``, ``Delete``, ``Remove``, ``Unregister``, also
    after a vSAN prefix) or an ``action=delete`` query (#4973) turns
    approval on and lifts the level to at least ``dangerous``. The review
    report for stored deletes calls this with the row's method and path to
    say what a fresh ingest would assign, before any connector floor.
    """
    safety_level = _safety_level_for(method)
    requires_approval = method in _DANGEROUS_VERBS or _has_destructive_action_hint(
        operation_id=operation_id, path=path
    )
    if requires_approval:
        safety_level = _raise_safety_level(safety_level, "dangerous")
    return safety_level, requires_approval


def _safety_level_for(method: str) -> SafetyLevel:
    """Heuristic safety classification by HTTP verb."""
    if method in _DANGEROUS_VERBS:
        return "dangerous"
    if method in _CAUTION_VERBS:
        return "caution"
    return "safe"


def _has_destructive_action_hint(*, operation_id: str | None, path: str) -> bool:
    """Return whether an operation name denotes a destructive VIM-style action.

    OpenAPI's ``operationId`` is the author-provided semantic identifier. A
    VI-JSON path also ends with the managed-object method, so inspect both: a
    vendor can omit ``operationId`` without bypassing the safety posture. A
    path whose query is ``action=delete`` is a delete sent as ``POST``. The
    word list and the rule live in :mod:`meho_backplane.delete_names`, shared
    with the grant checks, the flight recorder and the stored-delete review.
    """
    if operation_id is not None and is_destructive_action_name(operation_id):
        return True
    return destructive_action_name_in_path(path) is not None


def _raise_safety_level(current: SafetyLevel, floor: SafetyLevel) -> SafetyLevel:
    """Return the stricter tier; semantic hints must never weaken a tier."""
    return floor if _SAFETY_LEVEL_RANK[floor] > _SAFETY_LEVEL_RANK[current] else current


# code-quality-allow: function-size - pre-existing spec builder; #293 adds one key
def _build_parameter_schema(
    *,
    path: str,
    method: str,
    op_id: str,
    budget: _StoredSchemaBudget,
    path_level_params: list[Any],
    op_level_params: list[Any],
    request_body: Any,
    component_schemas: dict[str, Any],
    component_parameters: dict[str, Any],
    component_request_bodies: dict[str, Any],
) -> dict[str, object]:
    """Flatten path + operation parameters + request body into one JSON Schema object.

    Path-level parameters apply to every operation under the path
    (OpenAPI 3.x rule); operation-level parameters override them when
    both ``name`` and ``in`` match. Each surviving parameter becomes
    a top-level property on the returned object with the
    ``x-meho-param-loc`` extension carrying its OpenAPI ``in`` value.

    A path parameter whose declared ``name`` carries a leading RFC6570
    expression operator (``{"name": "+path", "in": "path"}`` for a
    ``/events/{+path}`` template) is keyed on the *bare* name (``path``) so
    the property matches the name the renderer resolves the value by after
    stripping the operator from the template (the operator set is shared via
    :data:`~meho_backplane.operations._rfc6570.RFC6570_PATH_OPERATORS`).
    ``descriptor.path`` keeps the operator verbatim -- the renderer needs it
    to select reserved expansion. A spec declaring both ``path`` and
    ``+path`` as path parameters collides on the bare key and raises
    :class:`InvalidSchemaError` rather than silently dropping one.

    Parameters may be inlined (``{"name": ..., "in": ..., "schema": ...}``)
    or referenced via ``{"$ref": "#/components/parameters/<name>"}`` —
    the second form is what ``vi-json.yaml`` uses on every operation
    (the shared ``moId`` path parameter). Refs are resolved against
    ``component_parameters`` here, before the resolved-param ``schema``
    field is itself ref-resolved against ``component_schemas`` (the
    parameter object's ``schema`` field can independently carry its
    own ``$ref`` into ``#/components/schemas/*``).

    The request body (when present) is inlined as a single ``body``
    property whose schema is the resolved ``application/json`` (or
    fallback) schema. Operators rarely need a body-param name; the
    dispatcher uses ``x-meho-param-loc == "body"`` to recover the
    payload regardless of property name. Operations with no params
    at all get the empty-but-valid ``{"type": "object", "properties":
    {}, "additionalProperties": false}``. The ``additionalProperties:
    false`` clause (#293) makes ``validate_params`` reject any param the
    op did not declare instead of defaulting it onto the vendor query.

    Nested ``$ref`` strings inside the inlined schemas are preserved
    verbatim, and the components they transitively reference are
    bundled under the returned schema's ``components.schemas`` key
    (#3095) — see :func:`~meho_backplane.operations.ingest.refs.collect_component_schema_closure`.
    A nested ref to a component the spec never defines raises
    :class:`InvalidSchemaError` naming the operation and the ref.
    """
    properties: dict[str, object] = {}
    required: list[str] = []

    merged: dict[tuple[str, str], dict[str, Any]] = {}
    for raw_param in [*path_level_params, *op_level_params]:
        resolved = _resolve_shallow_ref(raw_param, component_schemas, component_parameters)
        if not isinstance(resolved, dict):
            raise InvalidSchemaError(
                f"paths.{path}.{method.lower()}: parameter must be a mapping, "
                f"got {type(resolved).__name__}"
            )
        name = resolved.get("name")
        location = resolved.get("in")
        if not isinstance(name, str) or not isinstance(location, str):
            # OpenAPI demands both fields. Skip malformed entries
            # quietly — T4's review surfaces them at operator-review
            # time; aborting the whole ingest on one bad path would
            # block a 950-path spec on a single mistake.
            continue
        merged[(name, location)] = resolved

    _populate_param_properties(
        merged,
        properties=properties,
        required=required,
        component_schemas=component_schemas,
        path=path,
        method=method,
        op_id=op_id,
        budget=budget,
    )

    body_property = _build_body_property(request_body, component_schemas, component_request_bodies)
    if body_property is not None:
        body_schema = dict(body_property["schema"])
        body_schema["x-meho-param-loc"] = "body"
        properties["body"] = body_schema
        if body_property["required"]:
            required.append("body")

    # #293 (S05): ``additionalProperties: false`` fails closed on any param
    # the op never declared (else it defaults onto the vendor query string).
    schema: dict[str, object] = {
        "type": "object",
        "properties": properties,
        "additionalProperties": False,
    }
    if required:
        schema["required"] = required
    _attach_component_closure(
        schema=schema, component_schemas=component_schemas, path=path, method=method
    )
    return schema


def _bundle_response_components(
    response_schema: dict[str, object], component_schemas: dict[str, Any]
) -> None:
    """Bundle the shared schemas the answer schema uses, so a safety floor can read them.

    A nested ref to a component the spec never defines is left as it is,
    and every shared schema that does resolve is still bundled: an answer
    schema is never validated at dispatch, so it must not fail an ingest
    that worked before.
    """
    closure = _collect_component_schema_closure(
        response_schema, component_schemas, skip_unresolved=True
    )
    if closure:
        response_schema["components"] = {"schemas": closure}


def _attach_component_closure(
    *,
    schema: dict[str, object],
    component_schemas: dict[str, Any],
    path: str,
    method: str,
) -> None:
    """Bundle the components *schema*'s nested refs transitively reference.

    #3095: nested ``$ref`` strings survive the shallow inline verbatim,
    and the dispatcher validates against the stored schema standalone
    (no registry). Attaching the closure under the document's own
    ``components.schemas`` key lets ``#/components/schemas/<name>``
    resolve as a plain JSON Pointer at call time. Schemas with no
    nested component refs gain no key and persist byte-identically to
    pre-#3095 ingests. A ref to a component the spec never defines
    raises :class:`InvalidSchemaError` naming the operation.
    """
    try:
        closure = _collect_component_schema_closure(schema, component_schemas)
    except InvalidSchemaError as exc:
        raise InvalidSchemaError(f"paths.{path}.{method.lower()}: {exc}") from exc
    if closure:
        schema["components"] = {"schemas": closure}


def _populate_param_properties(
    merged: dict[tuple[str, str], dict[str, Any]],
    *,
    properties: dict[str, object],
    required: list[str],
    component_schemas: dict[str, Any],
    path: str,
    method: str,
    op_id: str,
    budget: _StoredSchemaBudget,
) -> None:
    """Add one JSON-Schema property per merged parameter, keyed on its name.

    Mutates *properties* and *required* in place (the body property is added by
    the caller afterwards). Each parameter's ``x-meho-param-loc`` carries its
    OpenAPI ``in``; a ``path`` parameter is implicitly required per OpenAPI 3.x.

    A path parameter whose declared ``name`` carries a leading RFC6570
    expression operator (e.g. VCF Operations-for-Logs declares
    ``{"name": "+path"}`` for the template ``/events/{+path}``) is keyed on the
    *bare* name (``path``): that is the name the renderer
    (:func:`~meho_backplane.operations._branches._substitute_path`) resolves
    the value by after stripping the operator from the template, and so the
    name the caller supplies. Keeping the operator in the property key would
    force the caller to pass ``+path`` to satisfy validation, which the renderer
    would then fail to resolve -- the #2003/#2066 dead-op. ``descriptor.path``
    keeps the operator verbatim so the renderer still selects reserved
    expansion.

    Two **path** parameters that collapse onto the same bare key (a spec
    declaring both ``path`` and ``+path``) raise :class:`InvalidSchemaError`
    rather than silently dropping one -- one of the resulting template vars
    would be unsatisfiable. A same-name collision *across different* ``in``
    locations (the legal OpenAPI ``id``-in-path + ``id``-in-query) is **not** a
    fault and never raises: the params flatten to one property (the model
    carries a single ``x-meho-param-loc`` per name), and the **path** location
    wins regardless of declaration order so the path template var stays
    satisfiable -- a query/header twin can't shadow it into an undispatchable
    op. The guard is scoped to path-vs-path so it never rejects this legal
    shape.

    A **header** parameter with a reserved name
    (:data:`~meho_backplane.connectors._shared.call_headers.RESERVED_CALL_HEADERS`:
    ``Authorization``, ``Cookie``, ``Host`` ...) gets no property, so a call
    that names it is refused as an undeclared parameter. MEHO sets these
    headers itself.

    Each property is a copy of the parameter's schema, and many parameters
    can name one large shared schema. So the length of each property is
    checked against the spec's :class:`_StoredSchemaBudget` as it is added,
    and an operation over the budget is refused before the next steps walk
    or encode all of its properties.
    """
    path_bare_names: set[str] = set()
    stored_chars = 0
    for (name, location), param in merged.items():
        if location == "header" and name.strip().lower() in RESERVED_CALL_HEADERS:
            # MEHO sets this header itself (sign-in, cookie, target address,
            # body framing); a caller value would replace it. OpenAPI also
            # says an ``Authorization`` header parameter is ignored.
            continue
        prop_schema = _build_param_property(param, component_schemas)
        prop_schema["x-meho-param-loc"] = location
        stored_chars += _assert_json_serializable(
            op_id=op_id,
            field="parameter_schema",
            schema=prop_schema,
            check=_after(budget.checker(op_id), stored_chars),
        )
        prop_name = name
        if location == "path":
            _operator, prop_name = split_path_operator(name)
            if prop_name in path_bare_names:
                # Another path param already claimed this bare key once the
                # RFC6570 operator was stripped (``path`` + ``+path``, in either
                # order). Failing loudly beats silently dropping a path var the
                # renderer still needs. Scoped to path-vs-path: a collision with
                # a non-path param of the same name is the legal cross-location
                # shape handled below.
                raise InvalidSchemaError(
                    f"paths.{path}.{method.lower()}: path parameter {name!r} "
                    f"normalises to property key {prop_name!r} (RFC6570 operator "
                    "stripped), which another path parameter already declares; a "
                    "spec must not declare both the bare and an operator-prefixed "
                    "form of one path variable."
                )
            path_bare_names.add(prop_name)
        elif prop_name in path_bare_names:
            # A non-path param shares its name with a path param already
            # placed. Don't let it overwrite the path property -- the path var
            # must stay substitutable or the op is undispatchable. Keep the
            # path binding; drop this twin (it can't have its own property key
            # in the flattened model anyway). Order-independent: the symmetric
            # "path declared after the twin" case is handled by the path branch
            # overwriting the twin below.
            continue
        properties[prop_name] = prop_schema
        is_required = param.get("required") is True or location == "path"
        if is_required and prop_name not in required:
            required.append(prop_name)


def _build_param_property(
    param: dict[str, Any],
    component_schemas: dict[str, Any],
) -> dict[str, object]:
    """Extract the JSON Schema fragment for one parameter.

    OpenAPI lets a parameter declare its type either via a ``schema``
    sub-object (the common case) or — for header / cookie /
    form-style — via the legacy inline-type form. The schema form
    wins; the legacy form falls back to ``{"type": <type>}`` synthesis.
    The parameter's ``description`` is hoisted into the property schema
    so the dispatcher's error messages stay informative.

    OpenAPI 3.1 (aligned with JSON Schema 2020-12) lets ``schema`` be
    a bare boolean: ``true`` accepts every value, ``false`` rejects
    every value. Both are normalised to their dict equivalents via
    :func:`_normalize_boolean_schema` so the rest of the parser can
    treat the property as a regular dict.
    """
    schema = param.get("schema")
    out: dict[str, object]
    if isinstance(schema, bool):
        normalised = _normalize_boolean_schema(schema)
        # _normalize_boolean_schema always returns a dict for bool input.
        assert normalised is not None
        out = dict(normalised)
    elif isinstance(schema, dict):
        resolved = _resolve_shallow_ref(schema, component_schemas)
        resolved_normalised = _normalize_boolean_schema(resolved)
        # ``None`` here means the resolved value isn't a dict OR a bool —
        # treat as untyped (matches anything). Real specs don't trip this.
        out = {} if resolved_normalised is None else dict(resolved_normalised)
    elif "type" in param:
        out = {"type": param["type"]}
    else:
        # Untyped param — accept any value. JSON Schema 2020-12 says
        # an empty object schema matches any value, which is what we
        # want here.
        out = {}
    if "description" in param and isinstance(param["description"], str):
        out.setdefault("description", param["description"])
    return out


def _build_body_property(
    request_body: Any,
    component_schemas: dict[str, Any],
    component_request_bodies: dict[str, Any],
) -> dict[str, Any] | None:
    """Return the ``{"schema": ..., "required": bool}`` body slot, or ``None``.

    The ``request_body`` argument may be an inline Request Body Object
    or a ``{"$ref": "#/components/requestBodies/<name>"}`` pointer
    (OpenAPI 3.0 §4.7.10 / 3.1 §4.8.13). The latter is uncommon in the
    v0.x catalogue today but is a first-class component bucket per the
    spec, so the resolver opts into the bucket via
    ``component_request_bodies``.
    """
    if not isinstance(request_body, dict):
        return None
    resolved = _resolve_shallow_ref(
        request_body,
        component_schemas,
        component_request_bodies=component_request_bodies,
    )
    if not isinstance(resolved, dict):
        return None
    content = resolved.get("content")
    if not isinstance(content, dict):
        return None
    media_type_schema = _select_media_type_schema(content, component_schemas)
    if media_type_schema is None:
        return None
    return {
        "schema": media_type_schema,
        # Strict identity check — OpenAPI's requestBody.required is a
        # boolean per spec, and accepting truthy strings ("yes") or
        # numbers would mis-mark mistyped specs as required-body when
        # the author meant something else. Anything not literally
        # ``True`` is treated as not-required.
        "required": resolved.get("required") is True,
    }


def _collect_2xx_response_codes(responses: dict[str, Any]) -> list[str]:
    """Return response keys to scan in preference order.

    Most-specific 2xx codes first, then OpenAPI 3.1's wildcard ``2XX``,
    then any other key starting with ``"2"`` that wasn't already
    picked.
    """
    # Annotate as list[str] so mypy widens the element type: the
    # comprehension over a tuple of string literals otherwise infers
    # list[Literal["200", ...]], which then rejects the "2XX" append,
    # the str-keyed extend, and the list[str] return (list is
    # invariant). mypy 2.3+ makes this inference; 2.1 did not.
    candidates: list[str] = [c for c in ("200", "201", "202", "203", "204") if c in responses]
    if "2XX" in responses:
        candidates.append("2XX")
    candidates.extend(
        key
        for key in responses
        if isinstance(key, str) and key.startswith("2") and key not in candidates
    )
    return candidates


def _extract_response_schema(
    *,
    responses: dict[str, Any],
    component_schemas: dict[str, Any],
    component_responses: dict[str, Any],
) -> dict[str, object] | None:
    """Pick the success response's schema, preferring ``200`` over ``201`` over wildcard.

    Each ``responses.<code>`` entry may be an inline Response Object
    or a ``{"$ref": "#/components/responses/<name>"}`` pointer
    (OpenAPI 3.0 §4.7.7 / 3.1 §4.8.16). The GitHub REST API spec uses
    response refs for every shared envelope (``accepted``,
    ``not_found``, ``validation_failed`` etc), so the resolver opts
    into the bucket via ``component_responses``.
    """
    if not isinstance(responses, dict):
        return None
    for code in _collect_2xx_response_codes(responses):
        response = _resolve_shallow_ref(
            responses[code],
            component_schemas,
            component_responses=component_responses,
        )
        if not isinstance(response, dict):
            continue
        content = response.get("content")
        if not isinstance(content, dict):
            continue
        schema = _select_media_type_schema(content, component_schemas)
        if schema is not None:
            return schema
    return None
