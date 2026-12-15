# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Request-context middleware (pure ASGI) and operator-identity binding.

Two concerns share this module: the request-scoped contextvar lifecycle
that every authenticated route inherits, and the small dependency
wrapper that binds operator identity into that same context after JWT
validation succeeds. Co-locating them keeps the contextvar contract
auditable in one file — the middleware sets up and tears down the
``request_id`` / ``operator_sub`` / ``tenant_id`` slots; the wrapper
populates the ``operator_sub`` and ``tenant_id`` slots at the
integration boundary where verify_jwt returns a trusted :class:`Operator`.

Request-context middleware (:class:`RequestContextMiddleware`)
==============================================================

For every HTTP request the middleware:

1. Extracts an incoming ``X-Request-Id`` header value, or generates a
   fresh UUID4 when absent. The value becomes the request's stable
   correlation id, surfaced in:

   - structlog's contextvars (every log emitted by the handler /
     downstream code automatically carries ``request_id``),
   - the ``X-Request-Id`` response header (so the CLI / smoke tests can
     correlate a 5xx back to the exact log line),
   - the structured ``request_completed`` log line emitted by the
     middleware after the handler returns.

2. Times the request via :func:`time.monotonic`, exposes the duration
   in milliseconds on the ``request_completed`` log, and observes it
   (in seconds) on the :data:`HTTP_REQUEST_DURATION_SECONDS` histogram.

3. Records the :data:`HTTP_REQUESTS_TOTAL` counter and the
   :data:`HTTP_REQUEST_DURATION_SECONDS` histogram, both labelled by
   ``method``, ``path``, ``status``. ``path`` is the matched FastAPI
   route template (e.g. ``/items/{item_id}``), or the constant
   :data:`UNMATCHED_ROUTE_LABEL` (``"__unmatched__"``) for unmatched
   routes (404s) — bounding label cardinality against a hostile 404
   scan. The ``request_completed`` / ``request_failed`` *log* keeps the
   literal request path for unmatched routes (a log line is not a
   bounded label set), so the forensic "what did the scanner probe"
   detail is preserved.

4. Never logs the values of sensitive request headers
   (``Authorization``, ``Cookie``, ``X-API-Key``). The middleware does
   not touch the headers individually for logging; this is enforced by
   the simple invariant that the only request fields it does log are
   ``method``, ``path``, ``status``, and ``duration_ms``. The redaction
   contract is asserted in :mod:`tests.test_observability` by sending
   real header values and grep-ing the captured log.

Pure-ASGI rather than ``BaseHTTPMiddleware`` is the deliberate choice
per the Starlette 1.0+ docs (BaseHTTPMiddleware spawns an anyio task
wrapper that interferes with streaming responses and complicates
contextvar lifetimes). The pattern below is the canonical "wrap
``send`` to mutate the response start" recipe.

Operator-identity binding (:func:`verify_jwt_and_bind`)
=======================================================

Authenticated routes declare ``Depends(verify_jwt_and_bind)`` instead
of ``Depends(verify_jwt)`` directly. The wrapper delegates to
:func:`~meho_backplane.auth.jwt.verify_jwt` for the actual security
work (signature, claims, JWKS rotation) and — only on success — binds
``operator_sub`` and ``tenant_id`` into structlog's contextvars. Every
log line emitted *after* this point under the same request context
(handler logs, the middleware's own ``request_completed`` line, the
audit middleware's ``audit_write_failed`` line) automatically carries
the operator's stable subject id and the tenant the request is scoped
to. ``tenant_id`` is bound as ``str(operator.tenant_id)`` rather than
the raw :class:`uuid.UUID`: structlog's :class:`JSONRenderer` cannot
serialise ``UUID`` natively (it raises ``TypeError`` at the bottom of
the JSON dump), and the string canonical form is what every downstream
log consumer (Loki query, jq filter, audit-row backfill) expects.
:class:`~meho_backplane.audit.AuditMiddleware` re-parses the string
back into a UUID before writing the audit row.

The binding lives in a dependency wrapper rather than the middleware
itself because the middleware is pure ASGI and runs *before* FastAPI
has resolved the request to a route — so it does not yet know whether
the route requires auth or which dependency would extract the
``Operator``. ``verify_jwt`` stays free of side effects so its unit
tests do not need to mock contextvars; the binding side effect is
introduced at the integration boundary, where it belongs.

The middleware's :func:`structlog.contextvars.clear_contextvars` call
at request entry is what guarantees ``operator_sub`` and ``tenant_id``
do not leak across requests served on the same asyncio task.
"""

from __future__ import annotations

import time
from typing import Final
from uuid import uuid4

import structlog
from fastapi import Depends, HTTPException, Request, status
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from meho_backplane.auth.addon_routes import reject_paired_addon_off_its_routes
from meho_backplane.auth.caller_record import bind_request_caller
from meho_backplane.auth.client_identity import bind_request_client
from meho_backplane.auth.conventions_drift_login import reject_conventions_drift_only_elsewhere
from meho_backplane.auth.current_tenant import bind_tenant_role_source
from meho_backplane.auth.jwt import verify_jwt, verify_jwt_platform_admin_way_back
from meho_backplane.auth.machine_logins import note_machine_login
from meho_backplane.auth.operator import Operator, PrincipalKind
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.metrics import HTTP_REQUEST_DURATION_SECONDS, HTTP_REQUESTS_TOTAL
from meho_backplane.targets.caller_view import bind_signed_in_rest_view
from meho_backplane.tenancy import ensure_tenant

__all__ = [
    "KB_EXPORT_PATH",
    "KB_EXPORT_ROUTE",
    "KB_IMPORT_PATH",
    "KB_IMPORT_ROUTE",
    "RUNNER_ALLOWED_PATH_PREFIXES",
    "SENSITIVE_HEADERS",
    "UNMATCHED_ROUTE_LABEL",
    "BroadcastDetailMiddleware",
    "RequestContextMiddleware",
    "verify_jwt_and_bind",
    "verify_jwt_and_bind_platform_admin_way_back",
]

#: Path-prefix allowlist for ``principal_kind=runner`` tokens (Initiative
#: #2415, #2502). A runner is a dumb, push-only executor with a read-only
#: credential scope: its token may reach **only** the outbound gateway
#: command plane (#2498, mounted under ``/api/v1/gateway/``) and the
#: assignment / result-ingest API (#2499, mounted under ``/api/v1/checks/``);
#: :func:`verify_jwt_and_bind` fail-closed 403s a runner token on every
#: other authenticated REST route. The two sibling tasks that build those
#: routes MUST mount them under these prefixes. Kept here — the single
#: authenticated-route seam — so the cage and the allowlist live together.
RUNNER_ALLOWED_PATH_PREFIXES: Final[tuple[str, ...]] = (
    "/api/v1/gateway/",
    "/api/v1/checks/",
)

#: The one REST route a ``kb_import_only`` login may reach (#5728): ``POST``
#: on this path. Every other method and route answers 403
#: ``kb_import_only_scope_violation``.
KB_IMPORT_PATH: Final[str] = "/api/v1/kb/import"
KB_IMPORT_ROUTE: Final[tuple[str, str]] = ("POST", KB_IMPORT_PATH)

#: The one REST route a ``kb_export_only`` login may reach (#5730): ``POST``
#: on this path. Every other method and route answers 403
#: ``kb_export_only_scope_violation``.
KB_EXPORT_PATH: Final[str] = "/api/v1/kb/export"
KB_EXPORT_ROUTE: Final[tuple[str, str]] = ("POST", KB_EXPORT_PATH)

#: Lower-cased header names whose values must never appear in logs or
#: metrics. The set is intentionally tiny — every entry is paid for in
#: review attention. Add new entries only when an explicit secret-bearing
#: header is introduced (e.g. ``X-Vault-Token`` in G2.2).
SENSITIVE_HEADERS: Final[frozenset[bytes]] = frozenset(
    {b"authorization", b"cookie", b"x-api-key"},
)

_REQUEST_ID_HEADER: Final[bytes] = b"x-request-id"
_BROADCAST_DETAIL_HEADER: Final[bytes] = b"x-broadcast-detail"

#: Metrics ``path`` label value for any request that matched no
#: registered route (typically a 404). Folding every unmatched literal
#: path to one constant is what bounds ``http_requests_total`` and
#: ``http_request_duration_seconds`` label cardinality — an
#: unauthenticated scanner spraying distinct 404 URLs would otherwise
#: mint one label value per URL on the unauthenticated ``/metrics``
#: endpoint (#2886). The literal path is still recorded on the log line
#: (see :func:`_log_path`) for forensics.
UNMATCHED_ROUTE_LABEL: Final[str] = "__unmatched__"

#: structlog contextvar key the broadcast resolver reads via
#: :func:`meho_backplane.broadcast.overrides.read_request_override`.
#: Kept as a module-level constant in this module (the binder) and as
#: a separately-documented constant in the reader's module; the two
#: must agree. Linting would not catch a drift, so the string literal
#: is intentionally short and greppable.
_BROADCAST_DETAIL_CONTEXTVAR_KEY: Final[str] = "broadcast_detail_override"


def _extract_request_id(scope: Scope) -> str:
    """Return the incoming ``X-Request-Id`` value or a fresh UUID4 hex."""
    for name, value in scope.get("headers", ()):
        if name.lower() == _REQUEST_ID_HEADER:
            decoded: str = value.decode("latin-1").strip()
            if decoded:
                return decoded
    return uuid4().hex


def _route_template(scope: Scope) -> str | None:
    """Return the matched FastAPI route template, or ``None`` if unmatched.

    FastAPI/Starlette populates ``scope["route"]`` once the router has
    resolved the request to an ``APIRoute``; its ``path`` attribute is
    the template (``/items/{id}``). Absent for unmatched routes (404s),
    where the caller picks the fall-back — a bounded constant for
    metrics (:func:`_metric_path_label`), the literal path for logs
    (:func:`_log_path`).
    """
    route = scope.get("route")
    template = getattr(route, "path", None)
    if isinstance(template, str) and template:
        return template
    return None


def _metric_path_label(scope: Scope) -> str:
    """Return the bounded ``path`` label for the request-facing metrics.

    The matched route template (``/items/{id}``) when the router
    resolved the request, else the constant :data:`UNMATCHED_ROUTE_LABEL`
    — never the literal request path. Labelling by the literal URL is
    the Prometheus cardinality anti-pattern that has caused real
    production outages, and on the unauthenticated ``/metrics`` endpoint
    it is a hardening gap: a scanner spraying distinct 404 URLs would
    fan the ``path`` label out without bound (#2886).
    """
    return _route_template(scope) or UNMATCHED_ROUTE_LABEL


def _log_path(scope: Scope) -> str:
    """Return the ``path`` for the structured request log.

    The matched route template when available, else the literal request
    path. Logs are not a bounded Prometheus label set, so the literal
    path is kept for unmatched routes — it is the forensic signal for
    *which* URL a scanner probed. Contrast :func:`_metric_path_label`,
    which must collapse unmatched routes to bound cardinality.
    """
    template = _route_template(scope)
    if template is not None:
        return template
    fallback = scope.get("path", "")
    return fallback if isinstance(fallback, str) else ""


class RequestContextMiddleware:
    """Pure-ASGI request-context middleware.

    Stateless beyond ``self.app`` — every request lives in its own
    closure scope. Required by the ASGI contract: a single middleware
    instance handles concurrent requests.
    """

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        request_id = _extract_request_id(scope)

        # Bind into structlog's contextvars so handler-side log calls
        # automatically include ``request_id``. ``clear_contextvars``
        # is critical: without it, contextvars from a previous request
        # served on the same asyncio task could leak into this one.
        structlog.contextvars.clear_contextvars()
        structlog.contextvars.bind_contextvars(request_id=request_id)

        start = time.monotonic()
        status_code: int = 0
        request_id_bytes = request_id.encode("latin-1")

        async def send_wrapper(message: Message) -> None:
            nonlocal status_code
            if message["type"] == "http.response.start":
                status_code = int(message.get("status", 0))
                # Append (don't replace) — preserve any X-Request-Id
                # the handler explicitly set. In practice handlers
                # don't set this header; the assignment is defensive.
                headers = list(message.get("headers", ()))
                headers.append((_REQUEST_ID_HEADER, request_id_bytes))
                message["headers"] = headers
            await send(message)

        log = structlog.get_logger()
        try:
            await self.app(scope, receive, send_wrapper)
        except Exception:
            duration_ms = round((time.monotonic() - start) * 1000, 2)
            log.exception(
                "request_failed",
                method=scope.get("method", ""),
                path=_log_path(scope),
                duration_ms=duration_ms,
            )
            raise

        elapsed_seconds = time.monotonic() - start
        duration_ms = round(elapsed_seconds * 1000, 2)
        method = scope.get("method", "")
        metric_path = _metric_path_label(scope)

        # Counter and histogram share the label set and the bounded
        # ``path`` label; the histogram observes full-precision seconds
        # (the log's ``duration_ms`` is rounded for human reading only).
        HTTP_REQUESTS_TOTAL.labels(
            method=method,
            path=metric_path,
            status=str(status_code),
        ).inc()
        HTTP_REQUEST_DURATION_SECONDS.labels(
            method=method,
            path=metric_path,
            status=str(status_code),
        ).observe(elapsed_seconds)

        log.info(
            "request_completed",
            method=method,
            path=_log_path(scope),
            status=status_code,
            duration_ms=duration_ms,
        )


def _extract_broadcast_detail(scope: Scope) -> str | None:
    """Return the lower-cased ``X-Broadcast-Detail`` header value, or ``None``.

    Walks ``scope["headers"]`` rather than constructing a Starlette
    :class:`~starlette.datastructures.Headers` object -- mirrors
    :func:`_extract_request_id`'s pattern in this module and keeps the
    middleware free of any starlette.datastructures import. Values are
    lower-cased for the comparison so callers don't have to: HTTP
    header values are case-insensitive in general, and the operator-
    facing contract is ``"full"`` (not ``"Full"``).
    """
    for name, value in scope.get("headers", ()):
        if name.lower() == _BROADCAST_DETAIL_HEADER:
            decoded: str = value.decode("latin-1").strip().lower()
            return decoded
    return None


class BroadcastDetailMiddleware:
    """Pure-ASGI middleware that parses ``X-Broadcast-Detail`` into structlog contextvars.

    Per Initiative #376 (G6.3) and Task #380 (G6.3-T3): an operator can
    upgrade a sensitive-class broadcast event (``credential_read`` /
    ``audit_query``) to full detail for one call by sending
    ``X-Broadcast-Detail: full``. The resolver in
    :mod:`meho_backplane.broadcast.overrides` reads the bound contextvar
    via :func:`~meho_backplane.broadcast.overrides.read_request_override`
    at publish time; this middleware is the HTTP-side binder.

    Chain placement
    ===============

    Registered inside :class:`RequestContextMiddleware` and outside
    :class:`~meho_backplane.audit.AuditMiddleware`. The required ordering
    is:

    1. ``RequestContextMiddleware`` (outermost) clears + binds
       ``request_id``.
    2. ``BroadcastDetailMiddleware`` (this) binds
       ``broadcast_detail_override`` if the header is present and valid.
    3. ``AuditMiddleware`` (innermost) reads
       ``broadcast_detail_override`` on the response side when computing
       the broadcast detail via the resolver.

    Co-locating with :class:`RequestContextMiddleware` (same module)
    keeps the contextvar lifecycle auditable from one file -- the
    outer middleware clears the slate at request entry and binds
    ``request_id``; this one binds (and symmetrically unbinds) the
    ``broadcast_detail_override`` slot.

    Opt-in only
    ===========

    Per Initiative #376 DoD, ``"full"`` is the only honored value: it
    upgrades a sensitive-class broadcast event. Any other value
    (including ``"aggregate"``, which would be a "weaken via header"
    request) is logged at ``info`` level under
    ``broadcast_detail_invalid_header`` and dropped silently -- the
    request still succeeds with a 2xx and the broadcast uses the
    default detail. A 4xx response would convert a benign client
    mistake into a request failure; the Initiative explicitly bans
    that shape.

    Lifecycle
    =========

    The bind is symmetric: :func:`structlog.contextvars.bind_contextvars`
    at entry, :func:`structlog.contextvars.unbind_contextvars` in a
    ``finally`` block at exit. The bracketing belt-and-suspenders the
    ``clear_contextvars`` call in :class:`RequestContextMiddleware` --
    which wipes the slate on the NEXT request's entry -- so a
    pathological reuse of an asyncio task that skipped the outer
    middleware would still see a clean slot.

    Non-HTTP scopes (lifespan, websocket) pass through unchanged --
    the ``X-Broadcast-Detail`` header is HTTP-only, and reading scope
    headers on a non-HTTP scope would either error or no-op depending
    on the ASGI server.
    """

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        raw = _extract_broadcast_detail(scope)
        if raw == "full":
            structlog.contextvars.bind_contextvars(
                **{_BROADCAST_DETAIL_CONTEXTVAR_KEY: "full"},
            )
            try:
                await self.app(scope, receive, send)
                return
            finally:
                structlog.contextvars.unbind_contextvars(
                    _BROADCAST_DETAIL_CONTEXTVAR_KEY,
                )

        if raw is not None:
            # Any value other than "full" -- the operator may have sent
            # "aggregate" hoping to downgrade a read op (rejected by
            # design) or a typo'd value. Logged at info so a forensic
            # query can find it; never raises 4xx.
            structlog.get_logger().info(
                "broadcast_detail_invalid_header",
                value=raw,
            )

        await self.app(scope, receive, send)


def _reject_runner_outside_gateway(operator: Operator, request: Request) -> None:
    """Fail-closed 403 a runner-kind token off the gateway allowlist (Initiative #2415, #2502).

    A ``principal_kind=runner`` token is a dumb, push-only executor with a
    read-only credential scope. It is accepted only on the gateway allowlist
    prefixes (:data:`RUNNER_ALLOWED_PATH_PREFIXES`) that the outbound command
    plane (#2498) and assignment API (#2499) mount under; every other
    authenticated REST route is 403 ``runner_scope_violation``. Keyed on the
    unforgeable ``principal_kind`` discriminator (a hardcoded Keycloak
    mapper), so a runner client that lost any other mapper still cannot roam
    the read API — the fail-open silent-carve-out failure #2489 documents.
    A no-op for every non-runner principal.
    """
    if operator.principal_kind is PrincipalKind.RUNNER and not request.url.path.startswith(
        RUNNER_ALLOWED_PATH_PREFIXES
    ):
        structlog.get_logger(__name__).warning(
            "runner_scope_violation",
            operator_sub=operator.sub,
            path=request.url.path,
            surface="rest",
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="runner_scope_violation",
        )


def _reject_kb_limited_login_elsewhere(operator: Operator, request: Request) -> None:
    """Refuse a login limited to one knowledge route on every other route.

    Two such logins exist, each a program in a CI job of the tenant's wiki:

    * ``kb_import_only`` (#5728) may only import pages: ``POST`` on
      :data:`KB_IMPORT_PATH`.
    * ``kb_export_only`` (#5730) may only export pages: ``POST`` on
      :data:`KB_EXPORT_PATH`.

    Any other method or path gets HTTP 403 ``<claim>_scope_violation``,
    whatever role the token names. A token with both claims reaches no
    route. A no-op for every other login.
    """
    route = (request.method, request.url.path)
    for limited, claim, allowed in (
        (operator.kb_import_only, "kb_import_only", KB_IMPORT_ROUTE),
        (operator.kb_export_only, "kb_export_only", KB_EXPORT_ROUTE),
    ):
        if limited and route != allowed:
            structlog.get_logger(__name__).warning(
                f"{claim}_scope_violation",
                operator_sub=operator.sub,
                method=request.method,
                path=request.url.path,
                surface="rest",
            )
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"{claim}_scope_violation",
            )


async def verify_jwt_and_bind(
    request: Request,
    operator: Operator = Depends(verify_jwt),
) -> Operator:
    """Validate the Bearer token and bind ``operator_sub`` + ``tenant_id``.

    Authenticated routes use this wrapper as their security dependency
    in place of :func:`~meho_backplane.auth.jwt.verify_jwt`::

        @router.get("/protected")
        async def protected(
            operator: Operator = Depends(verify_jwt_and_bind),
        ) -> ...:
            ...

    The wrapper relies on FastAPI's dependency-graph contract: ``verify_jwt``
    runs first; only if it returns successfully does this function execute,
    so a failed JWT validation never bleeds operator identity into a later
    request. The bound values are the OIDC ``sub`` claim — the stable
    operator identifier — and the ``tenant_id`` claim that scopes every
    per-tenant feature downstream of this point. ``name`` and ``email``
    are deliberately *not* bound, because they are soft identity claims
    that can vary across token refreshes and would noise the logs without
    adding traceability beyond what ``sub`` already provides.
    ``tenant_role`` is also intentionally absent: role authorisation is
    enforced at the dependency layer (G0.1-T4 ``require_role``), and
    binding it into log context would invite handlers to read it from
    contextvars instead of via the typed :class:`Operator` they receive
    by injection — degrading the typed-injection contract for no log
    value the ``operator_sub`` already lacks.

    ``tenant_id`` is bound as ``str(operator.tenant_id)`` because
    structlog's :class:`structlog.processors.JSONRenderer` ultimately
    delegates to :func:`json.dumps`, which cannot serialise
    :class:`uuid.UUID` natively (it raises ``TypeError``). The string
    canonical form is what every downstream consumer expects (Loki
    queries, jq filters, audit-row backfill scripts);
    :class:`~meho_backplane.audit.AuditMiddleware` parses the string
    back into a :class:`uuid.UUID` before writing the audit row.

    The middleware's request-entry :func:`structlog.contextvars.clear_contextvars`
    call is what guarantees the bound keys do not leak into the next
    request reusing the same asyncio task. We deliberately do **not**
    unbind here — the contextvars live only as long as the current
    request's ASGI scope, and clearing once per request entry is both
    cheaper and more robust than asymmetric unbind logic that would have
    to run in a finally clause inside the wrapper.

    Tenant just-in-time seeding (G0.8-T1)
    -------------------------------------
    Migration ``0002`` ships the ``tenant`` table empty and defers
    seeding; every tenant-scoped write (``documents``, ``graph_node``,
    ``graph_edge``, ``broadcast_override``) carries a FK to
    ``tenant(id)``, so a fresh deploy's first *real* write would fail
    ``documents_tenant_id_fkey`` until a matching row exists. This
    wrapper is the single point every authenticated route flows through
    (via ``require_role``), and the first place ``operator.tenant_id``
    is available as a verified value — the natural seam for an
    idempotent get-or-create. The seed runs in its **own** short
    session (the audit-middleware precedent: a request-path component
    that owns its session lifecycle via :func:`get_sessionmaker` rather
    than depending on the per-route ``get_session``), committed before
    the route runs so the row is visible to the route's own
    transaction. ``ensure_tenant`` is a single
    ``INSERT ... ON CONFLICT DO NOTHING`` (arbitrated against every
    unique index, not just ``id`` — see :func:`ensure_tenant` for the
    #983 concurrent-race rationale) — cheap and idempotent,
    so issuing it on every authenticated request (reads included) is
    acceptable for the v0.2 minimal scope; a process-level cache would
    be speculative and would risk masking a real empty-table state
    after a DB reset.

    The same session notes the login id of an agent, service or runner
    login (:func:`~meho_backplane.auth.machine_logins.note_machine_login`),
    so such a login never counts as a person behind another login.

    Returns:
        The same :class:`Operator` object that ``verify_jwt`` produced,
        not a copy -- the wrapper is transparent to the route handler.
    """
    return await _bind_operator(request, operator)


async def verify_jwt_and_bind_platform_admin_way_back(
    request: Request,
    operator: Operator = Depends(verify_jwt_platform_admin_way_back),
) -> Operator:
    """Like :func:`verify_jwt_and_bind`, for the unblock route only.

    It follows :func:`~meho_backplane.auth.jwt.verify_jwt_platform_admin_way_back`,
    so a platform admin blocked in the current tenant reaches the route.
    """
    return await _bind_operator(request, operator)


async def _bind_operator(request: Request, operator: Operator) -> Operator:
    """Bind the log context, apply the login cages and seed the tenant.

    Returns the same *operator* it gets, not a copy.
    """
    structlog.contextvars.bind_contextvars(
        operator_sub=operator.sub,
        tenant_id=str(operator.tenant_id),
        target_id=None,  # slot; resolve_target mutates on success (G0.3-T4)
    )
    bind_tenant_role_source(operator)
    bind_request_client(operator)
    bind_request_caller(operator)
    # Negative runner cage: runs after contextvar binding so a 403 is
    # attributable in the audit trail, and before tenant seeding so a caged
    # request does no DB write. See :func:`_reject_runner_outside_gateway`.
    _reject_runner_outside_gateway(operator, request)
    _reject_kb_limited_login_elsewhere(operator, request)
    reject_conventions_drift_only_elsewhere(operator, request)
    await reject_paired_addon_off_its_routes(operator, request)
    async with get_sessionmaker()() as session, session.begin():
        await ensure_tenant(operator.tenant_id, session)
        await note_machine_login(session, operator)
    # Signed in, tenant known: the call reads the targets of the whole
    # tenant. REST has no MCP profile and no agent connector list.
    bind_signed_in_rest_view()
    return operator
