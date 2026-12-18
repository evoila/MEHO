# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""OAuth 2.1 resource-server chain for the ``/mcp`` route.

This module is the MCP-side of the auth boundary: it consumes the same
Keycloak JWTs the chassis accepts but enforces a **different audience**
— the canonical MCP resource URI per RFC 8707 §2 — and emits the
RFC 9728 §5.1 ``WWW-Authenticate`` header on 401 so spec-conforming
MCP clients can discover the protected-resource metadata document and
follow the OAuth 2.1 + PKCE handshake. The chassis ``verify_jwt`` keeps
its existing ``KEYCLOAK_AUDIENCE`` audience for HTTP API routes; MCP
gets its own audience binding so a token issued for the HTTP API can't
be replayed at the MCP endpoint and vice-versa.

Reused chassis infrastructure
=============================

* :func:`~meho_backplane.auth.jwt.verify_jwt_for_audience` — the
  parameterised seam (signature + claims + kid-rotation + Operator
  projection). MCP simply passes its own ``expected_audience``.
* :class:`~meho_backplane.auth.operator.Operator` — same identity
  shape (sub / name / email / tenant_id / tenant_role / raw_jwt). MCP
  routes receive the operator by injection just like chassis routes.
* :func:`~meho_backplane.middleware.verify_jwt_and_bind` is **not**
  reused: this module ships its own :func:`verify_mcp_jwt_and_bind`
  that mirrors the binding contract (operator_sub + tenant_id into
  structlog contextvars) but layers WWW-Authenticate header injection
  on the 401 path.

Spec citations
==============

* MCP 2025-06-18 §Authorization —
  https://modelcontextprotocol.io/specification/2025-06-18/basic/authorization
  ("MCP servers MUST validate that tokens presented to them were
  specifically issued for them as the intended audience, according to
  RFC 8707 §2. Invalid or expired tokens MUST receive a HTTP 401
  response.")
* RFC 9728 §5.1 — Bearer-scheme WWW-Authenticate response containing
  the ``resource_metadata`` parameter pointing at the protected-
  resource metadata document.
* RFC 8707 — Resource Indicators. The ``resource`` parameter sent at
  the OAuth-AS during authorisation must equal the canonical MCP URI;
  the issued token's ``aud`` claim then binds to that resource.
"""

from __future__ import annotations

import structlog
from fastapi import Depends, Header, HTTPException, status

from meho_backplane.auth.addon_routes import reject_addon_on_mcp
from meho_backplane.auth.caller_record import bind_request_caller
from meho_backplane.auth.conventions_drift_login import (
    SCOPE_VIOLATION as CONVENTIONS_DRIFT_SCOPE_VIOLATION,
)
from meho_backplane.auth.current_tenant import TENANT_HEADER, bind_tenant_role_source
from meho_backplane.auth.jwt import header_value, mark_token_checked, verify_jwt_for_audience
from meho_backplane.auth.machine_logins import note_machine_login
from meho_backplane.auth.operator import Operator, PrincipalKind, is_human_principal
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.settings import Settings, get_settings

__all__ = [
    "MCP_SCOPES_SUPPORTED",
    "mcp_resource_uri",
    "verify_mcp_jwt",
    "verify_mcp_jwt_and_bind",
    "www_authenticate_header",
]

_log = structlog.get_logger(__name__)

# The scopes MEHO advertises to MCP clients: in ``scopes_supported`` of the
# protected-resource document and in the ``scope`` of the 401 challenge.
# MCP 2025-11-25 "Scope Selection Strategy": a client asks for the challenge
# ``scope`` first, then for ``scopes_supported``. ``offline_access`` is in
# the list so a client gets a login that renews itself instead of one that
# ends at the login server's short idle limit. ``mcp:admin`` is not listed:
# a client must ask for it on purpose.
MCP_SCOPES_SUPPORTED: tuple[str, ...] = ("mcp:read", "mcp:execute", "offline_access")


def mcp_resource_uri(settings: Settings | None = None) -> str:
    """Return the canonical MCP server URI for audience binding.

    Resolves in priority order:

    1. ``Settings.mcp_resource_uri`` when explicitly set — operators
       with non-default MCP mount points (e.g. ``/api/mcp``) override
       per environment. The value is normalised (``.strip()`` +
       ``.rstrip('/')``) so an operator who pastes the URI from a
       browser bar with a trailing slash, or leaves a stray newline in
       the env var, doesn't cause an ``aud`` mismatch against tokens
       whose ``resource`` parameter Keycloak emitted in canonical
       form. MCP 2025-06-18 §"Canonical Server URI" mandates the no-
       trailing-slash form for interop, so the normalisation also
       enforces the spec contract.
    2. ``f"{settings.backplane_url}/mcp"`` derived at use time.
    3. Empty string when neither is set — fail-closed for MCP: no JWT
       can have an empty audience claim, so every ``/mcp`` request 401s
       until an operator wires ``BACKPLANE_URL`` (or ``MCP_RESOURCE_URI``).
       Defence in depth: :func:`~meho_backplane.auth.jwt.verify_jwt_for_audience`
       short-circuits an empty expected_audience to a 401 explicitly so
       the fail-closed property is local to the verifier and doesn't
       depend on any honest-issuer assumption.

    Per MCP 2025-06-18 §Resource Parameter Implementation, the canonical
    form is lowercase scheme + host with no trailing slash; the helper
    strips any trailing slash on ``backplane_url`` before concatenating
    to enforce that convention.
    """
    settings = settings or get_settings()
    if settings.mcp_resource_uri:
        return settings.mcp_resource_uri.strip().rstrip("/")
    if not settings.backplane_url:
        return ""
    return f"{settings.backplane_url.rstrip('/')}/mcp"


def www_authenticate_header(settings: Settings | None = None) -> str:
    """Build the RFC 9728 §5.1 ``WWW-Authenticate`` header value.

    Shape per spec example::

        Bearer resource_metadata="https://meho.example/.well-known/oauth-protected-resource",
               scope="mcp:read mcp:execute offline_access"

    The ``scope`` parameter (RFC 6750 §3) lists
    :data:`MCP_SCOPES_SUPPORTED`. MCP 2025-11-25 says a server SHOULD send
    it, and clients use it first when they pick the scopes for a login.

    The metadata URL is rooted at ``backplane_url`` because RFC 9728
    §3 hosts the document at ``/.well-known/oauth-protected-resource``
    *on the resource server's origin*, not on the authorisation
    server. When ``backplane_url`` is empty (chassis-only deployment),
    the helper returns the bare ``Bearer`` challenge with no
    ``resource_metadata`` parameter — a degraded but spec-legal
    response that doesn't leak a malformed URL.
    """
    settings = settings or get_settings()
    base = settings.backplane_url.rstrip("/")
    if not base:
        return "Bearer"
    metadata_url = f"{base}/.well-known/oauth-protected-resource"
    scope = " ".join(MCP_SCOPES_SUPPORTED)
    return f'Bearer resource_metadata="{metadata_url}", scope="{scope}"'


async def verify_mcp_jwt(
    authorization: str | None = Header(default=None),
    meho_tenant: str | None = Header(default=None, alias=TENANT_HEADER, include_in_schema=False),
) -> Operator:
    """FastAPI dependency: validate the Bearer token for the MCP audience.

    Reuses :func:`~meho_backplane.auth.jwt.verify_jwt_for_audience` with
    :func:`mcp_resource_uri` as the ``expected_audience``. The chassis
    chain raises :class:`fastapi.HTTPException` with status 401 on
    every failure mode (missing header, malformed Authorization, JWKS
    unreachable, signature mismatch, expired token, audience mismatch,
    issuer mismatch, malformed JWT, malformed tenant claims). On any of
    those, this wrapper re-raises the same exception with the
    RFC 9728 §5.1 ``WWW-Authenticate`` header attached so MCP clients
    can discover the resource-metadata URL and walk the OAuth-RS
    discovery flow.

    A 401 is preserved verbatim — same detail token, same status code.
    Non-401 status codes from the chassis chain (400 ``tenant_not_chosen``
    is not one of them here, see below; 403 ``tenant_not_member`` /
    ``tenant_not_found``) propagate without the header injection.

    Current tenant (#5239): the ``Meho-Tenant`` header names the tenant
    the MCP session works in. A login with several tenants and no header
    is let through with ``tenant_chosen=False``; the dispatcher then
    allows only the connection start and ``meho_status``
    (:mod:`meho_backplane.mcp.tenant_gate`).
    """
    settings = get_settings()
    expected_audience = mcp_resource_uri(settings)
    try:
        operator = await verify_jwt_for_audience(
            authorization,
            expected_audience=expected_audience,
            requested_tenant=header_value(meho_tenant),
            allow_unchosen=True,
            # #6099: a profile token is allowed here; the dispatcher then
            # takes it only at ``?profile=`` with the same name.
            allow_mcp_profile=True,
        )
        return mark_token_checked(operator)
    except HTTPException as exc:
        if exc.status_code != 401:
            raise
        # Structured-log the MCP-side auth failure with a grep-able event
        # name. The chassis `verify_jwt` deliberately doesn't log auth
        # failures (the 401 surface is already on every chassis route);
        # /mcp is a new surface where operators want to distinguish MCP
        # 401 spikes from chassis 401 spikes. ``detail`` is the chassis
        # chain's failure-mode token (`missing_token` / `invalid_token`
        # / `jwks_unavailable` / `missing_tenant_claim` / etc.) — never
        # an operator-controllable string, so logging it verbatim is
        # safe (see auth/jwt.py docstring).
        _log.warning("mcp_auth_failed", detail=exc.detail)
        headers = dict(exc.headers or {})
        headers["WWW-Authenticate"] = www_authenticate_header(settings)
        raise HTTPException(
            status_code=exc.status_code,
            detail=exc.detail,
            headers=headers,
        ) from exc


async def verify_mcp_jwt_and_bind(
    operator: Operator = Depends(verify_mcp_jwt),
) -> Operator:
    """Validate the Bearer token *and* bind operator identity into contextvars.

    Mirrors the chassis :func:`~meho_backplane.middleware.verify_jwt_and_bind`
    pattern: every authenticated MCP route handler declares
    ``Depends(verify_mcp_jwt_and_bind)`` so the
    ``operator_sub`` and ``tenant_id`` slots end up in structlog's
    contextvars before the handler runs. The chassis
    :class:`~meho_backplane.audit.AuditMiddleware` reads ``operator_sub``
    to decide whether to write an audit row; without this binding the
    middleware would skip the row and the operator-action trail would
    have an `/mcp` shaped hole. G0.5-T5 (#250) layers MCP-specific
    audit semantics on top of this implicit chassis trail.

    ``tenant_id`` is bound as ``str(operator.tenant_id)`` for the same
    JSON-renderer reason the chassis wrapper documents — see
    :func:`~meho_backplane.middleware.verify_jwt_and_bind`.

    A login with several tenants and no ``Meho-Tenant`` header (#5239)
    arrives with ``tenant_chosen=False``. Nothing is bound for it: the
    chassis audit middleware then writes no row and the usage collector
    no event, so the placeholder tenant in its fields is never recorded.

    Runner cage (Initiative #2415, #2502)
    -------------------------------------
    A ``principal_kind=runner`` token is fail-closed 403'd here. The REST
    seam (:func:`~meho_backplane.middleware.verify_jwt_and_bind`) cages
    runner tokens to the gateway path prefixes, but the MCP chain is a
    **separate** seam that never passes through it — an audience-mapper
    misconfiguration is one realm edit away from letting a runner token
    reach ``/mcp``. No MCP surface is in a runner's read-only credential
    scope, so the rejection is unconditional (not path-scoped) and shares
    the REST cage's ``runner_scope_violation`` detail code.

    Add-on cage
    -----------
    A paired add-on reaches only a short list of REST routes, and ``/mcp``
    is not on it: 403 ``addon_route_closed``. A login with an add-on client
    id and no pairing gets 403 ``addon_login_not_paired``
    (:func:`~meho_backplane.auth.addon_routes.reject_addon_on_mcp`).
    """
    if operator.principal_kind is PrincipalKind.RUNNER:
        _log.warning("runner_scope_violation", operator_sub=operator.sub, surface="mcp")
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="runner_scope_violation",
        )
    if operator.kb_import_only:
        # #5728: a login that may only import knowledge has no MCP surface.
        _log.warning("kb_import_only_scope_violation", operator_sub=operator.sub, surface="mcp")
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="kb_import_only_scope_violation",
        )
    if operator.kb_export_only:
        # #5730: a login that may only export knowledge has no MCP surface.
        _log.warning("kb_export_only_scope_violation", operator_sub=operator.sub, surface="mcp")
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="kb_export_only_scope_violation",
        )
    if operator.conventions_drift_only:
        # A login that may only run the conventions drift check has no MCP surface.
        _log.warning(CONVENTIONS_DRIFT_SCOPE_VIOLATION, operator_sub=operator.sub, surface="mcp")
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN, detail=CONVENTIONS_DRIFT_SCOPE_VIOLATION
        )
    # The add-on login cage: the REST sign-in step refuses an add-on off
    # its short list, and /mcp is on no list.
    await reject_addon_on_mcp(operator)
    if not operator.tenant_chosen:
        # #5239: a session with no current tenant binds nothing, as the
        # REST status route does. The tenant fields hold a placeholder,
        # so no audit row, usage event or log line may name it.
        return operator
    structlog.contextvars.bind_contextvars(
        operator_sub=operator.sub,
        tenant_id=str(operator.tenant_id),
    )
    bind_tenant_role_source(operator)
    bind_request_caller(operator)
    if not is_human_principal(operator):
        # A machine login never counts as a person behind another login.
        async with get_sessionmaker()() as session, session.begin():
            await note_machine_login(session, operator)
    return operator
