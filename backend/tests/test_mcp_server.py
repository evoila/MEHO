# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Tests for the MCP Streamable HTTP transport entrypoint (G0.5-T1, #246).

Covers the acceptance criteria on issue #246:

* ``/mcp`` accepts JSON-RPC 2.0 POST bodies.
* ``initialize`` returns ``protocolVersion=2025-06-18``, capabilities,
  and a ``serverInfo`` payload pinned to the running app's version.
* ``initialize`` with missing ``protocolVersion`` returns
  :data:`~meho_backplane.mcp.schemas.INVALID_PARAMS` (``-32602``).
* ``notifications/initialized`` is acknowledged with HTTP 202 and no
  body, per MCP Streamable HTTP §"Sending Messages to the Server".
* Unknown methods return :data:`~meho_backplane.mcp.schemas.METHOD_NOT_FOUND`
  (``-32601``) for requests, and 202 (silently dropped) for notifications.
* Parse errors return :data:`~meho_backplane.mcp.schemas.PARSE_ERROR`
  (``-32700``) with ``id: null`` per JSON-RPC spec §5.
* Wrong ``jsonrpc`` envelope returns
  :data:`~meho_backplane.mcp.schemas.INVALID_REQUEST` (``-32600``).
* ``ping`` returns ``result: {}``.
* Bearer-auth-free calls succeed (T1 has no auth; T2 adds it).

Note on AC #3 wording
=====================

The issue body's AC list says ``notifications/initialized`` "returns 204
no content". The MCP Streamable HTTP spec requires HTTP **202** Accepted
for notifications (§"Sending Messages to the Server", "the server MUST
return HTTP status code 202 Accepted with no body"). The spec MUST
overrides the AC's HTTP-code detail — the intent ("acknowledge with no
body") is met either way; the wire code follows the spec.
"""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any
from uuid import UUID

import pytest
from fastapi.testclient import TestClient

from meho_backplane.auth.operator import Operator, TenantRole
from meho_backplane.main import app
from meho_backplane.mcp.auth import verify_mcp_jwt_and_bind
from meho_backplane.mcp.schemas import (
    INTERNAL_ERROR,
    INVALID_PARAMS,
    INVALID_REQUEST,
    METHOD_NOT_FOUND,
    PARSE_ERROR,
    PROTOCOL_VERSION,
)
from meho_backplane.mcp.server import _MAX_REQUEST_BODY_BYTES
from meho_backplane.mcp.session_binding import issue_session_id
from meho_backplane.settings import get_settings
from meho_backplane.version import deployed_version_label

_DISPATCH_TEST_OPERATOR: Operator = Operator(
    sub="dispatcher-test-operator",
    name="Dispatcher Test",
    email=None,
    raw_jwt="fixture-jwt-not-real",
    tenant_id=UUID("00000000-0000-0000-0000-00000000a0a0"),
    tenant_role=TenantRole.OPERATOR,
)


async def _fixture_verify_mcp_jwt_and_bind() -> Operator:
    """Dependency override used by every dispatcher unit test.

    The real :func:`~meho_backplane.mcp.auth.verify_mcp_jwt_and_bind`
    validates the Bearer token against Keycloak's JWKS and the MCP
    canonical URI. End-to-end coverage of that chain lives in
    :mod:`tests.test_mcp_auth`; here we only care about the JSON-RPC
    dispatch + transport semantics, so overriding the dependency with
    a fixture :class:`Operator` keeps these tests independent of the
    full OAuth-RS round trip.
    """
    return _DISPATCH_TEST_OPERATOR


@pytest.fixture
def client(monkeypatch: pytest.MonkeyPatch) -> Iterator[TestClient]:
    """:class:`TestClient` with ``verify_mcp_jwt_and_bind`` overridden.

    The shared :mod:`conftest` autouse fixture supplies a per-test
    SQLite ``DATABASE_URL`` with the schema migrated, so the app's
    lifespan and middleware chain boot cleanly under
    :class:`fastapi.testclient.TestClient` without any per-test
    plumbing here. The dependency override skips the full Bearer-token
    chain (covered in :mod:`tests.test_mcp_auth`) so each test in this
    file can focus on JSON-RPC dispatch semantics.

    The chassis env vars (``KEYCLOAK_ISSUER_URL`` / ``KEYCLOAK_AUDIENCE``
    / ``VAULT_ADDR`` / ``BACKPLANE_URL``) are pinned here because the
    dispatch path now calls :func:`~meho_backplane.settings.get_settings`
    (to read ``mcp_require_session_id`` in
    :func:`~meho_backplane.mcp.server._bind_mcp_session_id`), and
    ``Settings`` raises on an unset Keycloak knob. This mirrors the
    convention documented in :mod:`tests.conftest` (every test file pins
    these) and the ``required_settings_env`` fixture in
    :mod:`tests.mcp_test_fixtures`. The ``cache_clear`` brackets evict any
    ``Settings`` constructed under a different env before/after this test.
    """
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", "https://keycloak.test/realms/meho")
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", "meho-backplane")
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    monkeypatch.setenv("BACKPLANE_URL", "https://meho.test")
    get_settings.cache_clear()
    app.dependency_overrides[verify_mcp_jwt_and_bind] = _fixture_verify_mcp_jwt_and_bind
    try:
        yield TestClient(app)
    finally:
        app.dependency_overrides.pop(verify_mcp_jwt_and_bind, None)
        get_settings.cache_clear()


def _post_mcp(client: TestClient, body: Any) -> Any:
    """POST *body* (JSON) to ``/mcp`` and return the response object."""
    return client.post("/mcp", json=body)


# ---------------------------------------------------------------------------
# initialize handshake
# ---------------------------------------------------------------------------


def test_initialize_returns_protocol_version_capabilities_and_serverinfo(
    client: TestClient,
) -> None:
    """A well-formed ``initialize`` returns the spec-mandated payload."""
    response = _post_mcp(
        client,
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {},
                "clientInfo": {"name": "test-client", "version": "0.0.1"},
            },
        },
    )

    assert response.status_code == 200
    body = response.json()
    assert body["jsonrpc"] == "2.0"
    assert body["id"] == 1
    assert "error" not in body

    result = body["result"]
    assert result["protocolVersion"] == PROTOCOL_VERSION
    assert result["serverInfo"] == {
        "name": "meho-backplane",
        "version": deployed_version_label(),
    }
    # T3 (#248) registers tools/* and resources/* handlers, so the
    # capabilities envelope advertises both surfaces. ``listChanged:
    # false`` because v0.2 doesn't emit `notifications/tools/list_changed`
    # (registry is populated at startup); ``subscribe: false`` because
    # v0.2 doesn't implement `resources/subscribe`.
    assert result["capabilities"]["tools"] == {"listChanged": False}
    assert result["capabilities"]["resources"] == {
        "listChanged": False,
        "subscribe": False,
    }


def test_initialize_serverinfo_version_reports_deployed_build(
    client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """``serverInfo.version`` reflects the deployed release, not ``__version__``.

    #2746: the field used to render the static package ``__version__``
    (pinned to ``0.1.0-dev``), so the upgrade-verify guidance in
    ``docs/cross-repo/mcp-client-setup.md`` could not read the live build
    off it. It is now wired to
    :func:`~meho_backplane.version.deployed_version_label`, which renders
    ``CHART_VERSION`` (``v``-prefixed) exactly as the UI footer does
    (#1698). Setting ``CHART_VERSION`` and observing it on the wire proves
    the handshake reports the deployed build rather than the dev stub.
    """
    monkeypatch.setenv("CHART_VERSION", "0.27.0")
    response = _post_mcp(
        client,
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {},
                "clientInfo": {"name": "test-client", "version": "0.0.1"},
            },
        },
    )

    assert response.status_code == 200
    server_info = response.json()["result"]["serverInfo"]
    assert server_info["version"] == "v0.27.0"
    assert server_info["version"] != "0.1.0-dev"


def test_initialize_without_protocol_version_returns_invalid_params(
    client: TestClient,
) -> None:
    """``initialize`` missing required ``protocolVersion`` → -32602."""
    response = _post_mcp(
        client,
        {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "initialize",
            "params": {"capabilities": {}},
        },
    )

    assert response.status_code == 200
    body = response.json()
    assert body["id"] == 2
    assert body["error"]["code"] == INVALID_PARAMS
    assert "result" not in body


# ---------------------------------------------------------------------------
# G0.15-T4 (#1213): server-side Mcp-Session-Id issuance on initialize
#
# MCP 2025-06-18 §"Session Management" rule 1: the server MAY assign a
# session id at initialization by returning it in an ``Mcp-Session-Id``
# response header on the ``InitializeResult``. Rule 2: if the server
# did so, clients MUST include the header on every subsequent request.
# The capture-and-write chain
# (:func:`~meho_backplane.mcp.server._bind_mcp_session_id` →
# :func:`~meho_backplane.mcp.audit._resolve_uuid_contextvar` →
# ``audit_log.agent_session_id``) was already in place; the regression
# the v0.7.0 release-body's G0.14-T6 #1147 callout promised was inert
# because MEHO never issued an id — clients (Claude Code by default,
# per a consumer dogfood finding) therefore had nothing to
# echo back, so every MCP audit row landed with ``agent_session_id:
# null`` regardless of the ``capture_mode: "when_negotiated"`` advertisement.
# ---------------------------------------------------------------------------


def test_initialize_issues_mcp_session_id_response_header(
    client: TestClient,
) -> None:
    """AC: a successful ``initialize`` returns an ``Mcp-Session-Id`` response header.

    Per MCP 2025-06-18 §"Session Management" rule 1 the server is the
    only side that may assign session ids; clients (rule 2) only echo
    what the server gave them. G0.15-T4 #1213 makes MEHO stamp the
    header so the capture chain has something to capture.
    """
    response = _post_mcp(
        client,
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {},
                "clientInfo": {"name": "test-client", "version": "0.0.1"},
            },
        },
    )

    assert response.status_code == 200
    header = response.headers.get("mcp-session-id")
    assert header, "initialize must emit an Mcp-Session-Id response header"
    # Canonical UUID string — the same shape ``_bind_mcp_session_id``
    # parses on subsequent requests and ``_resolve_uuid_contextvar``
    # writes to ``audit_log.agent_session_id``.
    UUID(header)


def test_initialize_session_ids_are_unique_per_handshake(
    client: TestClient,
) -> None:
    """Two initialize calls → two distinct session ids.

    The issuance helper is a fresh :func:`uuid.uuid4` per call. A
    deterministic / shared id would have it collide across concurrent
    Claude Code sessions and merge their audit-replay walks (G8.2)
    into one false-positive bundle.
    """
    envelope = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": PROTOCOL_VERSION,
            "capabilities": {},
            "clientInfo": {"name": "test-client", "version": "0.0.1"},
        },
    }
    first = _post_mcp(client, envelope).headers.get("mcp-session-id")
    second = _post_mcp(client, envelope).headers.get("mcp-session-id")

    assert first and second
    assert first != second


def test_initialize_does_not_overwrite_client_supplied_session_id(
    client: TestClient,
) -> None:
    """A resume / replay attempt that carries an inbound ``Mcp-Session-Id``
    is not overwritten by the server's issuance side.

    Rationale: the client-supplied id was given to this login before
    (``_bind_mcp_session_id`` refuses any other id and has already put
    this one on the contextvar), so the server accepts it and does not
    overwrite it on the response. This preserves the client's
    correlation key across a re-initialize handshake on the same
    logical session.
    """
    client_session = str(issue_session_id(_DISPATCH_TEST_OPERATOR.sub))
    response = client.post(
        "/mcp",
        json={
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {},
                "clientInfo": {"name": "test-client", "version": "0.0.1"},
            },
        },
        headers={"Mcp-Session-Id": client_session},
    )

    assert response.status_code == 200
    # Server didn't overwrite — either it echoed nothing back (no
    # outbound header) or it preserved the inbound one. We accept
    # both shapes here because the absence of an outbound header is
    # spec-conformant (rule 1 is MAY, not MUST), and is the cheaper
    # path; what matters is that the server did not invent a new
    # one in defiance of the client's already-supplied correlation
    # key.
    outbound = response.headers.get("mcp-session-id")
    assert outbound is None or outbound == client_session


def test_initialize_jsonrpc_error_does_not_issue_session_id(
    client: TestClient,
) -> None:
    """A failed ``initialize`` (missing ``protocolVersion``) must not leak a session id.

    The spec wants the id pinned to a real session; a degenerate
    handshake (JSON-RPC ``error`` envelope) has no real session to
    pin to.
    """
    response = _post_mcp(
        client,
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {"capabilities": {}},
        },
    )

    assert response.status_code == 200
    body = response.json()
    assert "error" in body
    assert response.headers.get("mcp-session-id") is None


def test_non_initialize_methods_do_not_issue_session_id(
    client: TestClient,
) -> None:
    """``tools/list`` / ``ping`` / etc. must not stamp a fresh session id.

    Only ``initialize`` is the handshake the spec permits the server
    to use for assignment. A later RPC has no contract to renegotiate
    a session mid-flight; if the client already has an id it sends
    it inbound (and we capture it), and if it doesn't, the audit row
    stays NULL.
    """
    response = _post_mcp(
        client,
        {"jsonrpc": "2.0", "id": 1, "method": "ping"},
    )

    assert response.status_code == 200
    assert response.headers.get("mcp-session-id") is None


# ---------------------------------------------------------------------------
# notifications/initialized
# ---------------------------------------------------------------------------


def test_notifications_initialized_returns_202_with_empty_body(
    client: TestClient,
) -> None:
    """The post-initialize notification: 202 Accepted, no body."""
    response = _post_mcp(
        client,
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
    )

    assert response.status_code == 202
    assert response.content == b""


def test_notifications_initialized_with_extraneous_id_still_returns_202(
    client: TestClient,
) -> None:
    """Buggy clients that include an id on a ``notifications/*`` method
    still get 202 — the method semantics are spec-defined as
    notification-only regardless of the envelope's id field.
    """
    response = _post_mcp(
        client,
        {
            "jsonrpc": "2.0",
            "id": 99,
            "method": "notifications/initialized",
        },
    )

    assert response.status_code == 202
    assert response.content == b""


# ---------------------------------------------------------------------------
# Unknown method routing
# ---------------------------------------------------------------------------


def test_unknown_method_returns_method_not_found_for_request(
    client: TestClient,
) -> None:
    """A request-shaped call to an unregistered method → -32601."""
    response = _post_mcp(
        client,
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "totally_made_up_method",  # never registered
        },
    )

    assert response.status_code == 200
    body = response.json()
    assert body["id"] == 3
    assert body["error"]["code"] == METHOD_NOT_FOUND
    assert "totally_made_up_method" in body["error"]["message"]


def test_unknown_notification_returns_202(client: TestClient) -> None:
    """Notification (no id) to an unregistered method → 202, dropped."""
    response = _post_mcp(
        client,
        {"jsonrpc": "2.0", "method": "completely_unknown_method"},
    )

    assert response.status_code == 202
    assert response.content == b""


# ---------------------------------------------------------------------------
# JSON-RPC envelope errors
# ---------------------------------------------------------------------------


def test_parse_error_on_invalid_json(client: TestClient) -> None:
    """Non-JSON body → -32700, id=null per JSON-RPC §5."""
    response = client.post(
        "/mcp",
        content=b"this is not json",
        headers={"content-type": "application/json"},
    )

    assert response.status_code == 200
    body = response.json()
    assert body["jsonrpc"] == "2.0"
    assert body["id"] is None
    assert body["error"]["code"] == PARSE_ERROR


def test_empty_body_returns_parse_error(client: TestClient) -> None:
    """Empty body → -32700 with an explicit "empty body" message.

    Caught explicitly so the error message is informative rather than
    the default "Expecting value" from :func:`json.loads`.
    """
    response = client.post(
        "/mcp",
        content=b"",
        headers={"content-type": "application/json"},
    )

    assert response.status_code == 200
    body = response.json()
    assert body["id"] is None
    assert body["error"]["code"] == PARSE_ERROR
    assert "empty" in body["error"]["message"]


def test_array_body_returns_invalid_request(client: TestClient) -> None:
    """JSON-RPC batch arrays are unsupported in T1 → -32600."""
    response = _post_mcp(
        client,
        [{"jsonrpc": "2.0", "id": 1, "method": "ping"}],
    )

    assert response.status_code == 200
    body = response.json()
    assert body["id"] is None
    assert body["error"]["code"] == INVALID_REQUEST


def _padded_ping_body(total_bytes: int) -> bytes:
    """Build a valid ``ping`` request envelope padded to exactly *total_bytes*.

    The padding rides in an ignored ``params`` member so the payload
    stays well-formed JSON-RPC — proving a rejection is about the
    body's *size*, not its shape.
    """
    prefix = b'{"jsonrpc": "2.0", "id": 1, "method": "ping", "params": {"pad": "'
    suffix = b'"}}'
    pad_len = total_bytes - len(prefix) - len(suffix)
    assert pad_len >= 0, "total_bytes too small for the envelope"
    return prefix + b"x" * pad_len + suffix


def test_oversize_body_rejected_at_transport(client: TestClient) -> None:
    """A body over the transport cap → HTTP 413 + -32600, id=null.

    The declared ``Content-Length`` already exceeds
    :data:`~meho_backplane.mcp.server._MAX_REQUEST_BODY_BYTES`, so the
    guard rejects before any parsing — the payload being a well-formed
    ``ping`` envelope proves dispatch was never reached (a dispatched
    ping would have returned ``result: {}``).
    """
    response = client.post(
        "/mcp",
        content=_padded_ping_body(_MAX_REQUEST_BODY_BYTES + 1),
        headers={"content-type": "application/json"},
    )

    assert response.status_code == 413
    body = response.json()
    assert body["id"] is None
    assert body["error"]["code"] == INVALID_REQUEST
    assert "exceeds" in body["error"]["message"]


def test_oversize_chunked_body_rejected_at_transport(client: TestClient) -> None:
    """An over-cap body without ``Content-Length`` is caught by the streaming arm.

    Generator content posts as chunked transfer (no declared length),
    so the header fast-reject can't fire; the incremental read must
    stop the moment the running total crosses the cap.
    """
    oversize = _padded_ping_body(_MAX_REQUEST_BODY_BYTES + 1)
    chunk_size = 64 * 1024
    chunks = [oversize[i : i + chunk_size] for i in range(0, len(oversize), chunk_size)]

    response = client.post(
        "/mcp",
        content=iter(chunks),
        headers={"content-type": "application/json"},
    )

    assert response.status_code == 413
    body = response.json()
    assert body["id"] is None
    assert body["error"]["code"] == INVALID_REQUEST


def test_at_limit_body_still_dispatches(client: TestClient) -> None:
    """A body exactly at the transport cap flows through to normal dispatch."""
    response = client.post(
        "/mcp",
        content=_padded_ping_body(_MAX_REQUEST_BODY_BYTES),
        headers={"content-type": "application/json"},
    )

    assert response.status_code == 200
    body = response.json()
    assert body["id"] == 1
    assert body["result"] == {}
    assert "error" not in body


def test_wrong_jsonrpc_version_returns_invalid_request(client: TestClient) -> None:
    """Envelope with ``jsonrpc`` != "2.0" → -32600.

    The id can be echoed back when it's syntactically parseable; the
    dispatcher's best-effort id extractor preserves it so the client
    can correlate the failure with the in-flight request.
    """
    response = _post_mcp(
        client,
        {"jsonrpc": "1.0", "id": 4, "method": "ping"},
    )

    assert response.status_code == 200
    body = response.json()
    assert body["id"] == 4
    assert body["error"]["code"] == INVALID_REQUEST


def test_request_missing_method_returns_invalid_request(client: TestClient) -> None:
    """Envelope without a ``method`` field → -32600."""
    response = _post_mcp(
        client,
        {"jsonrpc": "2.0", "id": 5},
    )

    assert response.status_code == 200
    body = response.json()
    assert body["id"] == 5
    assert body["error"]["code"] == INVALID_REQUEST


@pytest.mark.parametrize("bad_id", [True, False])
def test_bool_id_is_rejected_as_invalid_request(
    client: TestClient,
    bad_id: bool,
) -> None:
    """``bool`` ids violate JSON-RPC §4.1.2 (Number/String/NULL only).

    ``bool`` subclasses ``int`` in Python, so without an explicit reject
    Pydantic would coerce ``True`` → ``1`` / ``False`` → ``0`` and echo
    that integer in the response, breaking the client's id correlation.
    The field validator on :class:`JsonRpcRequest.id` and the bool-
    short-circuit in :func:`_coerce_request_id` both gate this.
    """
    response = _post_mcp(
        client,
        {"jsonrpc": "2.0", "id": bad_id, "method": "ping"},
    )

    assert response.status_code == 200
    body = response.json()
    # The error response carries id=null because the raw id was not a
    # valid JSON-RPC id; echoing the bool would propagate the bug.
    assert body["id"] is None
    assert body["error"]["code"] == INVALID_REQUEST


# ---------------------------------------------------------------------------
# ping utility
# ---------------------------------------------------------------------------


def test_ping_returns_empty_result(client: TestClient) -> None:
    """``ping`` returns ``result: {}``."""
    response = _post_mcp(
        client,
        {"jsonrpc": "2.0", "id": 7, "method": "ping"},
    )

    assert response.status_code == 200
    body = response.json()
    assert body["jsonrpc"] == "2.0"
    assert body["id"] == 7
    assert body["result"] == {}
    assert "error" not in body


# ---------------------------------------------------------------------------
# Wire shape: result and error are mutually exclusive on the wire
# ---------------------------------------------------------------------------


def test_success_response_omits_error_member(client: TestClient) -> None:
    """Per JSON-RPC §5, a successful response MUST NOT include ``error``."""
    response = _post_mcp(
        client,
        {"jsonrpc": "2.0", "id": 9, "method": "ping"},
    )

    body = response.json()
    assert "result" in body
    assert "error" not in body


def test_error_response_omits_result_member(client: TestClient) -> None:
    """Per JSON-RPC §5, an error response MUST NOT include ``result``."""
    response = _post_mcp(
        client,
        {"jsonrpc": "2.0", "id": 10, "method": "no_such_method"},
    )

    body = response.json()
    assert "error" in body
    assert "result" not in body


# ---------------------------------------------------------------------------
# MCP-Protocol-Version header validation
# ---------------------------------------------------------------------------


def test_protocol_version_header_matching_supported_is_accepted(
    client: TestClient,
) -> None:
    """Header present + matching ``PROTOCOL_VERSION`` → request proceeds normally."""
    response = client.post(
        "/mcp",
        json={"jsonrpc": "2.0", "id": 100, "method": "ping"},
        headers={"MCP-Protocol-Version": PROTOCOL_VERSION},
    )

    assert response.status_code == 200
    body = response.json()
    assert body["id"] == 100
    assert body["result"] == {}


def test_protocol_version_header_unsupported_returns_400(
    client: TestClient,
) -> None:
    """Header present + unsupported value → HTTP 400 per spec MUST.

    MCP 2025-06-18 §Protocol Version Header: "If the server receives a
    request with an invalid or unsupported `MCP-Protocol-Version`, it
    MUST respond with `400 Bad Request`."
    """
    response = client.post(
        "/mcp",
        json={"jsonrpc": "2.0", "id": 101, "method": "ping"},
        headers={"MCP-Protocol-Version": "1999-01-01"},
    )

    assert response.status_code == 400
    body = response.json()
    assert body["id"] == 101
    assert body["error"]["code"] == INVALID_REQUEST
    assert "1999-01-01" in body["error"]["message"]


def test_protocol_version_header_absent_is_accepted_transitionally(
    client: TestClient,
) -> None:
    """Header absent on non-initialize → accepted (transitional lenience).

    Spec SHOULD-assume-2025-03-26 doesn't help us — v0.2 doesn't support
    that revision. T1 accepts header-absent so clients that don't yet
    emit it aren't broken. T6 (#251) will pin the strict-mode contract.
    """
    response = _post_mcp(
        client,
        {"jsonrpc": "2.0", "id": 102, "method": "ping"},
    )

    assert response.status_code == 200
    assert response.json()["id"] == 102


def test_initialize_does_not_require_protocol_version_header(
    client: TestClient,
) -> None:
    """``initialize`` is exempt — clients don't know the version yet.

    Per spec, the header is required on "all subsequent requests" after
    initialize. The initialize call itself happens before negotiation,
    so any header value (or its absence) is accepted on that call.
    """
    response = client.post(
        "/mcp",
        json={
            "jsonrpc": "2.0",
            "id": 103,
            "method": "initialize",
            "params": {"protocolVersion": PROTOCOL_VERSION},
        },
        # Deliberately wrong header — would normally trigger 400 but
        # initialize is exempt.
        headers={"MCP-Protocol-Version": "1999-01-01"},
    )

    assert response.status_code == 200
    body = response.json()
    assert body["id"] == 103
    assert body["result"]["protocolVersion"] == PROTOCOL_VERSION


# ---------------------------------------------------------------------------
# Method-not-allowed for non-POST verbs (transport contract)
# ---------------------------------------------------------------------------


def test_get_on_mcp_endpoint_returns_405(client: TestClient) -> None:
    """The Streamable HTTP transport allows clients to GET ``/mcp`` to
    open an SSE stream (§"Listening for Messages from the Server").
    T1 doesn't implement the SSE branch; FastAPI auto-replies 405 to GET
    on a POST-only route, which is the spec's allowed fallback ("the
    server ... return HTTP 405 Method Not Allowed").
    """
    response = client.get("/mcp")
    assert response.status_code == 405


# ---------------------------------------------------------------------------
# register_method duplicate-registration guard
# ---------------------------------------------------------------------------


def test_register_method_rejects_duplicate_registration() -> None:
    """``register_method`` is a programmer-error gate, not a network one.

    Test isolation: ``register_method`` raises *before* mutating
    ``_DISPATCH`` (the duplicate check runs ahead of the dict
    assignment), so a passing run leaves no residue in the module-
    level registry. No fixture-level cleanup is needed.
    """
    from meho_backplane.mcp.server import register_method

    async def _dummy(
        _operator: Operator,
        _params: dict[str, Any] | None,
    ) -> dict[str, Any]:
        return {}

    with pytest.raises(RuntimeError, match="already registered"):
        register_method("initialize", _dummy)


# ---------------------------------------------------------------------------
# Internal error path
# ---------------------------------------------------------------------------


def test_handler_exception_becomes_internal_error(
    client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A handler that raises an unexpected exception → -32603.

    Exercises the generic ``except Exception`` arm of the dispatcher.
    Registers a one-shot handler via ``monkeypatch`` on the module-level
    ``_DISPATCH`` dict so the test doesn't pollute the global registry.
    """
    from meho_backplane.mcp import server as server_module

    async def _boom(
        _operator: Operator,
        _params: dict[str, Any] | None,
    ) -> dict[str, Any]:
        raise ValueError("boom")

    monkeypatch.setitem(server_module._DISPATCH, "test_boom", _boom)

    response = _post_mcp(
        client,
        {"jsonrpc": "2.0", "id": 11, "method": "test_boom"},
    )

    assert response.status_code == 200
    body = response.json()
    assert body["id"] == 11
    assert body["error"]["code"] == INTERNAL_ERROR


def test_handler_returning_non_dict_scalar_becomes_internal_error(
    client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A handler that returns a non-dict / non-BaseModel value → -32603.

    This is the load-bearing handler-bug guard at the end of
    ``mcp_dispatch``: if a handler returns a list, string, int, or any
    other shape that isn't a JSON-RPC ``result`` body, the dispatcher
    must convert that to INTERNAL_ERROR rather than emit a wire-broken
    envelope. ``test_handler_exception_becomes_internal_error`` covers
    the ``except Exception`` arm; this case is the "handler returned
    successfully but with the wrong shape" arm.
    """
    from meho_backplane.mcp import server as server_module

    async def _list_returner(
        _operator: Operator,
        _params: dict[str, Any] | None,
    ) -> list[int]:
        # Plausible handler bug: forgetting to wrap the items in a
        # ``{"items": [...]}`` dict before returning.
        return [1, 2, 3]

    monkeypatch.setitem(server_module._DISPATCH, "test_bad_shape", _list_returner)

    response = _post_mcp(
        client,
        {"jsonrpc": "2.0", "id": 12, "method": "test_bad_shape"},
    )

    assert response.status_code == 200
    body = response.json()
    assert body["id"] == 12
    assert body["error"]["code"] == INTERNAL_ERROR
    assert "result" in body["error"]["message"].lower()


# ---------------------------------------------------------------------------
# G0.14-T6 (#1147) — mcp_session_id_capture_mode helper
# ---------------------------------------------------------------------------


def _pin_chassis_env(monkeypatch: pytest.MonkeyPatch) -> None:
    """Pin the chassis-required env vars so ``get_settings()`` constructs.

    Mirrors :func:`tests.test_settings._base_env`. These unit tests
    exercise the capture-mode helper directly (no FastAPI dependency
    fixture), so the env needs pinning in-test.
    """
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", "https://keycloak.test/realms/meho")
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", "meho-backplane")
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    monkeypatch.setenv("DATABASE_URL", "sqlite+aiosqlite:///:memory:")


def test_mcp_session_id_capture_mode_default_is_when_negotiated(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Default env (no ``MCP_REQUIRE_SESSION_ID``) → ``"when_negotiated"`` (#2700).

    Not ``"always"``: capture is header-driven, and a header-less
    caller that skipped the handshake writes a NULL-session row. The
    honest label states that a session id is captured only when the
    client negotiated one.
    """
    from meho_backplane.mcp.server import mcp_session_id_capture_mode

    _pin_chassis_env(monkeypatch)
    monkeypatch.delenv("MCP_REQUIRE_SESSION_ID", raising=False)
    get_settings.cache_clear()
    try:
        assert mcp_session_id_capture_mode() == "when_negotiated"
    finally:
        get_settings.cache_clear()


def test_mcp_session_id_capture_mode_enforced_when_env_set(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """``MCP_REQUIRE_SESSION_ID=true`` → ``"enforced"``."""
    from meho_backplane.mcp.server import mcp_session_id_capture_mode

    _pin_chassis_env(monkeypatch)
    monkeypatch.setenv("MCP_REQUIRE_SESSION_ID", "true")
    get_settings.cache_clear()
    try:
        assert mcp_session_id_capture_mode() == "enforced"
    finally:
        get_settings.cache_clear()
