# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Keycloak JWT validation — JWKS fetch + cache + ``verify_jwt`` dependency.

This module is the load-bearing security primitive for every protected
route in the backplane. Every authenticated request flows through
:func:`verify_jwt`, which:

1. Reads the ``Authorization: Bearer <token>`` header.
2. Resolves the JWKS for the configured Keycloak issuer (cached
   in-memory; bounded by a TTL and refreshed on a kid-miss).
3. Verifies the JWT's signature, ``exp`` / ``nbf`` (with leeway),
   ``iss``, and ``aud`` against the configured values.
4. Returns an :class:`~meho_backplane.auth.operator.Operator` model
   carrying the validated claims plus the original token string (the
   raw JWT is needed verbatim by G2.2-T2's Vault forward-auth).

Library choice (per ADR 0004 — see Initiative #21 / Task #13):
``authlib.jose``. The module emits a deprecation warning recommending
``joserfc`` (authlib's own successor); we keep ``authlib.jose`` for v0.1
because the published API is stable until authlib 2.0 and the issue
body's reference sketch targets it. Migration to ``joserfc`` is tracked
as a v0.2 candidate.

JWKS-cache shape: a single module-level tuple of ``(jwks_dict,
fetched_at_monotonic)``. v0.1 runs single-worker uvicorn so the in-process
cache is fine; multi-worker deployments would need a Redis-backed shared
cache to avoid N worker-local round trips against Keycloak. That upgrade
is recorded in #21's "Out of scope" section.

Concurrency: the module-level cache is guarded by an ``asyncio.Lock`` so
the first wave of authenticated requests after startup doesn't fan out N
concurrent JWKS fetches.

Readiness probe: :func:`keycloak_readiness_probe` performs a *synchronous*
fetch against the same JWKS endpoint to bridge the registry's
``Callable[[], ProbeResult]`` contract (Task #19) to the network reality.
It is deliberately independent of the async cache — readiness must report
"is the dependency reachable right now?", not "did we last reach it
during a JWT verify?".

Token contents and bearer secrets are *never* logged. The tenant-claim
extraction failure paths log only the configured claim name (an
operator-controlled config string) and, for malformed values, the bad
value verbatim — that value has already been signed by the trusted
issuer and is therefore part of the issuer's claim namespace, never a
caller-controlled secret. The ``request_id`` correlation bound by
:mod:`meho_backplane.middleware` ties each log line back to the
originating request without exposing identity before authentication
completes.
"""

from __future__ import annotations

import asyncio
import base64
import json
import re
import time
import warnings
from collections import OrderedDict
from collections.abc import Iterable
from typing import Any, NoReturn
from uuid import UUID

import httpx
import pydantic
import structlog

# ``authlib.jose`` emits an ``AuthlibDeprecationWarning`` at first
# import, recommending ``joserfc`` (authlib's own successor). The
# published API stays compatible until authlib 2.0, and the issue
# body's reference sketch targets it; v0.1 commits to ``authlib.jose``
# and tracks migration as a v0.2 candidate. We deliberately do *not*
# suppress this import-time warning — ``authlib.deprecate`` calls
# ``warnings.simplefilter("always", AuthlibDeprecationWarning)`` which
# overrides any nested ``catch_warnings`` context. The single warning
# in pytest output is intentional and serves as the migration breadcrumb.
from authlib.jose import JsonWebKey, JsonWebToken
from authlib.jose.errors import (
    BadSignatureError,
    DecodeError,
    ExpiredTokenError,
    InvalidClaimError,
    InvalidTokenError,
    JoseError,
    MissingClaimError,
)
from fastapi import Header, HTTPException, status

from meho_backplane.auth.current_tenant import (
    TENANT_HEADER,
    reject_duplicate_tenants,
    select_current_tenant,
)
from meho_backplane.auth.mcp_profile_claim import read_mcp_profile_claim, refuse_profile_token
from meho_backplane.auth.operator import (
    MACHINE_PRINCIPAL_KINDS,
    Operator,
    PrincipalKind,
    RoleGroup,
    TenantMembership,
    TenantRole,
    group_grant,
    old_group_of,
)
from meho_backplane.health import ProbeResult
from meho_backplane.settings import Settings, get_settings

# NOTE: structlog logger is resolved per-call inside the helpers below
# rather than held as a module-level proxy. Production sets
# ``cache_logger_on_first_use=True`` in
# ``meho_backplane.logging.configure_logging``; a cached BoundLogger
# pins a reference to the ``_CONFIG.default_processors`` list it was
# built with, and later ``structlog.configure(...)`` calls *replace*
# (not mutate) that reference — so test fixtures that swap the
# processor chain (``structlog.testing.capture_logs``, per-test
# ``configure`` + ``reset_defaults``) cannot reach the orphaned
# reference the cached logger still holds. Same precedent + rationale
# as ``meho_backplane.retrieval.embedding.EmbeddingService`` (see
# ``docs/codebase/backend.md``). Per-call cost is a few microseconds;
# acceptable on these 401 paths which are not latency-critical.
# Originally exposed by the ``-n 3 --dist loadscope`` flake in #738.

__all__ = [
    "AUDIENCE_NOT_CONFIGURED_REMEDIATION",
    "clear_jwks_cache",
    "keycloak_readiness_probe",
    "mark_token_checked",
    "parse_tenant_entry",
    "refuse_blocked_principal",
    "role_groups_of",
    "verify_jwt",
    "verify_jwt_for_audience",
    "verify_jwt_platform_admin_way_back",
]

#: HTTP timeout for both the OIDC discovery hit and the JWKS hit. Keep
#: tight: a hung Keycloak should fail-closed quickly rather than
#: starving request capacity.
_HTTP_TIMEOUT_SECONDS: float = 5.0

#: Operator-facing remediation appended to the ``audience_not_configured``
#: 401. The bare ``audience_not_configured`` token told an operator *that*
#: the MCP audience was unset but not *what to do* — the consumer dogfood
#: signal (#633) was an operator staring at a context-free 401 with the
#: ``/mcp`` surface dark. The text names the two settings that resolve the
#: audience and the Keycloak audience-mapper step, and links the operator
#: runbook. Static (no token/claim/secret interpolation) so it stays safe
#: to surface in an unauthenticated 401 body and to log verbatim from
#: :func:`meho_backplane.mcp.auth.verify_mcp_jwt`.
AUDIENCE_NOT_CONFIGURED_REMEDIATION: str = (
    "audience_not_configured: the MCP resource URI is unset, so every /mcp "
    "request fails closed. Set MCP_RESOURCE_URI (e.g. https://<host>/mcp, no "
    "trailing slash) or BACKPLANE_URL (the URI is then derived as "
    "${BACKPLANE_URL}/mcp), and add a Keycloak oidc-audience-mapper carrying "
    "that exact value on the client that issues the caller's token. See "
    "docs/cross-repo/mcp-client-setup.md Step 1."
)

#: Algorithms accepted on the JWS header. Pinning to ``RS256`` mitigates
#: the algorithm-confusion class of attacks (CVE-2016-10555); Keycloak
#: defaults to ``RS256`` for ID/access tokens. Add other RS/ES variants
#: here only when a specific Keycloak realm requires them.
_ACCEPTED_ALGORITHMS: tuple[str, ...] = ("RS256",)

# Module-level JWKS cache. ``_jwks_cache`` is None until the first fetch
# succeeds; ``_jwks_fetched_at`` is the monotonic clock value at the
# successful fetch. monotonic time is used (not wall clock) so a system
# clock jump never silently extends or invalidates the cache.
_jwks_cache: dict[str, Any] | None = None
_jwks_fetched_at: float = 0.0
_jwks_lock: asyncio.Lock = asyncio.Lock()

#: Forced-refresh cooldown (S22 / #310). On an unknown-``kid`` token the
#: decoder forces a live JWKS re-fetch (discovery GET + JWKS GET) that
#: deliberately skips the TTL. Unbounded, a stream of well-formed but
#: unsigned bearer tokens carrying random ``kid`` headers would drive one
#: Keycloak round-trip *per request* — an unauthenticated caller steering
#: downstream work. This cooldown refuses a *second* forced refresh
#: within the window (measured from the last permitted forced refresh, not
#: from an ordinary cache-fill), so a burst of distinct unknown ``kid`` values
#: costs at most one round-trip per window. A genuine key rotation arrives
#: well after the last forced refresh (a natural traffic gap), so it still
#: refreshes once and authenticates.
_FORCE_REFRESH_COOLDOWN_SECONDS: float = 30.0

#: Bounded negative cache of ``kid`` values confirmed absent from the
#: keyset *after* a forced refresh (S22 / #310). A repeat of such a
#: ``kid`` fails closed without another refresh, extending the bound
#: past the cooldown for a kid an attacker replays slowly. Entries carry
#: an insertion timestamp and expire after ``_NEGATIVE_KID_TTL_SECONDS``
#: so a ``kid`` Keycloak later publishes recovers within the JWKS
#: staleness envelope; the cache is size-bounded (LRU eviction) so it
#: cannot itself grow without limit under a distinct-``kid`` flood.
_NEGATIVE_KID_TTL_SECONDS: float = 300.0
_NEGATIVE_KID_CACHE_MAX: int = 128

#: Monotonic timestamp of the last permitted forced refresh. ``-inf``
#: means "never", so the first forced refresh after startup (or after a
#: cache clear) is always allowed — preserving the bounded single-retry
#: contract and the genuine-rotation path.
_last_forced_refresh_at: float = float("-inf")

#: ``kid`` -> monotonic insertion time for the negative cache. An
#: ``OrderedDict`` gives O(1) LRU bounding via ``move_to_end`` /
#: ``popitem(last=False)``.
_negative_kids: OrderedDict[str, float] = OrderedDict()


def clear_jwks_cache() -> None:
    """Invalidate the JWKS cache. Test-only — never call from production."""
    global _jwks_cache, _jwks_fetched_at, _last_forced_refresh_at
    _jwks_cache = None
    _jwks_fetched_at = 0.0
    _last_forced_refresh_at = float("-inf")
    _negative_kids.clear()


async def _http_get_json(url: str) -> dict[str, Any]:
    """Fetch *url* and return the parsed JSON body.

    Wrapped in its own helper so tests can monkey-patch a single seam,
    and so the timeout / error-mapping policy lives in one place.
    Network failures are re-raised as :class:`httpx.HTTPError` for the
    caller to translate into a probe failure or a 401.
    """
    async with httpx.AsyncClient(timeout=_HTTP_TIMEOUT_SECONDS) as client:
        response = await client.get(url)
        response.raise_for_status()
        data: Any = response.json()
        if not isinstance(data, dict):
            raise httpx.HTTPError(f"expected JSON object from {url}, got {type(data).__name__}")
        return data


async def _resolve_jwks_uri(settings: Settings) -> str:
    """Fetch the OIDC discovery doc and return the ``jwks_uri`` field.

    Keycloak guarantees the well-known endpoint at
    ``{realm}/.well-known/openid-configuration``; ``{realm}`` is
    ``KEYCLOAK_DISCOVERY_URL`` when set, else the issuer. We deliberately
    re-resolve discovery on every cache miss rather than caching the
    URI long-term; the cost is one extra round trip per cache miss
    (rare), and it lets operators rotate Keycloak realms (and the
    associated ``jwks_uri``) without restarting the backplane.
    """
    discovery_url = f"{settings.keycloak_discovery_base}/.well-known/openid-configuration"
    discovery = await _http_get_json(discovery_url)
    jwks_uri = discovery.get("jwks_uri")
    if not isinstance(jwks_uri, str) or not jwks_uri:
        raise httpx.HTTPError(f"discovery doc at {discovery_url} missing 'jwks_uri'")
    return jwks_uri


async def _fetch_jwks(*, force_refresh: bool = False) -> dict[str, Any]:
    """Return a JWKS dict, fetching from Keycloak when the cache is stale.

    Cache-hit conditions:

    * ``_jwks_cache`` is populated, AND
    * ``force_refresh`` is False, AND
    * ``time.monotonic() - _jwks_fetched_at`` is below the configured TTL.

    Otherwise the function fetches discovery → JWKS, repopulates the
    cache atomically under ``_jwks_lock``, and returns the new dict.
    The lock prevents a thundering herd on first request after startup
    or after a TTL expiry.
    """
    global _jwks_cache, _jwks_fetched_at

    settings = get_settings()
    ttl = settings.keycloak_jwks_cache_ttl_seconds

    if (
        not force_refresh
        and _jwks_cache is not None
        and (time.monotonic() - _jwks_fetched_at) < ttl
    ):
        return _jwks_cache

    async with _jwks_lock:
        # Re-check inside the lock — a sibling coroutine may have
        # populated the cache while we were waiting.
        if (
            not force_refresh
            and _jwks_cache is not None
            and (time.monotonic() - _jwks_fetched_at) < ttl
        ):
            return _jwks_cache

        jwks_uri = await _resolve_jwks_uri(settings)
        jwks = await _http_get_json(jwks_uri)
        if not isinstance(jwks.get("keys"), list):
            raise httpx.HTTPError(f"JWKS at {jwks_uri} missing 'keys' array")

        _jwks_cache = jwks
        _jwks_fetched_at = time.monotonic()
        return jwks


def _accepted_issuers(settings: Settings) -> list[str]:
    """Return the ``iss`` values a token may carry, with and without ``/``.

    Keycloak publishes its issuer without a trailing slash
    (``https://<host>/realms/<realm>``). Other OIDC providers always
    end theirs with one — authentik publishes
    ``https://<host>/application/o/<slug>/``. OIDC Discovery 1.0 §4.3
    says ``iss`` is identical to the published issuer, slash included,
    so a single exact value can only ever match one of the two
    families. Accepting both forms of the *configured* issuer keeps
    the check strict against a different issuer while letting the
    operator type the value with or without the slash.
    """
    base = str(settings.keycloak_issuer_url).rstrip("/")
    return [base, f"{base}/"]


def _decode_with_jwks(
    token: str,
    jwks: dict[str, Any],
    settings: Settings,
    *,
    expected_audience: str,
) -> Any:
    """Verify *token* against *jwks* and return the validated claims.

    Wrapped behind the ``warnings.catch_warnings`` block to suppress the
    authlib-jose deprecation noise on every request — the deprecation is
    a v0.2 migration item, not a per-request signal.

    ``expected_audience`` is passed by the caller so MCP routes (G0.5-T2)
    can validate against the MCP canonical URI rather than the chassis
    ``KEYCLOAK_AUDIENCE``. The chassis ``verify_jwt`` passes
    ``settings.keycloak_audience`` to preserve existing behaviour.
    """
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        jwt = JsonWebToken(list(_ACCEPTED_ALGORITHMS))
        key_set = JsonWebKey.import_key_set(jwks)
        claims = jwt.decode(
            token,
            key_set,
            claims_options={
                "iss": {
                    "essential": True,
                    "values": _accepted_issuers(settings),
                },
                "aud": {
                    "essential": True,
                    "value": expected_audience,
                },
                # ``sub`` is REQUIRED by OIDC core §2 / RFC 9068 §2.2.1
                # on access tokens. Marking it essential here pushes the
                # check into authlib's structured ``MissingClaimError``
                # path so :func:`_classify_decode_error` can surface a
                # specific ``missing_sub`` code instead of letting the
                # claim drop through to :func:`_operator_from_claims`'s
                # generic fallback (where it would collapse to the
                # opaque ``invalid_token`` code v0.3.1 shipped — see
                # G0.9.1-T12, consumer Addendum II walls #2 / #3).
                "sub": {"essential": True},
                # ``exp`` is REQUIRED by RFC 9068 §2.2.1 on access
                # tokens. Without ``essential`` authlib's
                # ``claims.validate()`` only checks expiry *when ``exp``
                # is present* — a token omitting ``exp`` decodes cleanly
                # and is accepted as non-expiring. Marking it essential
                # turns the absence into a ``MissingClaimError`` so
                # :func:`_classify_missing_claim` surfaces ``missing_exp``
                # (security backlog row L1).
                "exp": {"essential": True},
            },
        )
        claims.validate(leeway=settings.keycloak_jwt_leeway_seconds)
        return claims


# Exception classes that authlib raises for any kind of token-content
# failure (signature, claims, structure). Grouped so ``verify_jwt`` can
# dispatch them through :func:`_classify_decode_error` into a structured
# 401 detail code. ``_DECODE_ERRORS_WITH_VALUEERROR`` adds ``ValueError``
# for the post-refresh retry path where a residual kid-miss must also
# fail-closed as 401 rather than triggering another infinite refresh
# loop.
_AUTHLIB_DECODE_ERRORS: tuple[type[Exception], ...] = (
    BadSignatureError,
    DecodeError,
    ExpiredTokenError,
    InvalidClaimError,
    InvalidTokenError,
    MissingClaimError,
    JoseError,
)
_DECODE_ERRORS_WITH_VALUEERROR: tuple[type[Exception], ...] = (
    ValueError,
    *_AUTHLIB_DECODE_ERRORS,
)


# ``MissingClaimError`` does not expose the claim name as an attribute
# the way ``InvalidClaimError`` does (``InvalidClaimError.claim_name``);
# the canonical authlib 1.7 constructor stores the name only in the
# ``description`` field as ``"Missing '<claim>' claim"``. Parse it back
# out so :func:`_classify_decode_error` can branch on the specific
# missing claim (``sub`` / ``aud`` / ``iss``) rather than collapsing
# every missing essential claim into one opaque code. The pattern is
# anchored to the documented authlib message format; if a future
# authlib release changes the wording, the fallback branch logs the
# raw description as ``detail`` so an operator still has the
# diagnostic value in the log line.
_MISSING_CLAIM_NAME_RE: re.Pattern[str] = re.compile(r"Missing '([^']+)' claim")


def _http_401(detail: str) -> HTTPException:
    """Build the 401 the dependency raises on any failure path.

    Centralised so the contract is one-line-changeable and so detail
    strings don't drift across call sites — the dispatch table tests
    in Task #25 will assert on these tokens verbatim.
    """
    return HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=detail)


def _classify_invalid_claim(
    exc: InvalidClaimError,
    *,
    expected_audience: str,
    expected_issuer: str,
) -> tuple[str, dict[str, Any]]:
    """``InvalidClaimError`` → specific code per `claim_name`.

    Split out of :func:`_classify_decode_error` so the parent stays
    inside the code-quality function-length budget. ``InvalidClaimError``
    is the only authlib decode exception that carries the offending
    claim name as a structured attribute (``claim_name``); the parent
    dispatches all other exception classes inline.
    """
    claim_name = getattr(exc, "claim_name", None) or "unknown"
    if claim_name == "aud":
        return "invalid_audience", {
            "claim_name": "aud",
            "expected_audience": expected_audience,
        }
    if claim_name == "iss":
        return "invalid_issuer", {
            "claim_name": "iss",
            "expected_issuer": expected_issuer,
        }
    return "invalid_claim", {"claim_name": claim_name}


def _classify_missing_claim(
    exc: MissingClaimError,
) -> tuple[str, dict[str, Any]]:
    """``MissingClaimError`` → specific code per parsed claim name.

    Authlib 1.7's ``MissingClaimError`` does not expose the claim name
    as an attribute (only ``InvalidClaimError`` does); the constructor
    stores it in ``description`` as ``"Missing '<claim>' claim"``. The
    regex parse falls back to the raw description in the log line if a
    future authlib release changes the wording — the diagnostic value
    is preserved even if the specific code lands as the generic
    ``missing_claim``.
    """
    description = getattr(exc, "description", "") or ""
    match = _MISSING_CLAIM_NAME_RE.search(description)
    claim_name = match.group(1) if match else None
    if claim_name == "sub":
        # RFC 9068 §2.2.1 makes ``sub`` REQUIRED on access tokens.
        # Promoted from ``invalid_token`` (the v0.3.1 catch-all in
        # :func:`_operator_from_claims`) to a specific code per
        # G0.9.1-T12.
        return "missing_sub", {"claim_name": "sub"}
    if claim_name == "exp":
        # RFC 9068 §2.2.1 makes ``exp`` REQUIRED on access tokens. A
        # token without ``exp`` would otherwise be accepted as
        # non-expiring; the essential-``exp`` entry in
        # :func:`_decode_with_jwks`'s ``claims_options`` routes the
        # absence here so it fails closed (security backlog row L1).
        return "missing_exp", {"claim_name": "exp"}
    if claim_name == "aud":
        return "missing_audience", {"claim_name": "aud"}
    if claim_name == "iss":
        return "missing_issuer", {"claim_name": "iss"}
    return "missing_claim", {
        "claim_name": claim_name,
        "detail": description,
    }


def _classify_decode_error(
    exc: BaseException,
    settings: Settings,
    *,
    expected_audience: str,
) -> tuple[str, dict[str, Any]]:
    """Map an authlib decode/claims exception to a structured 401 code.

    Returns ``(detail_code, log_fields)``:

    * ``detail_code`` — value put into the 401 body. Machine-readable
      and low info-leak: ``invalid_audience`` / ``invalid_issuer`` /
      ``missing_sub`` / ``missing_exp`` / ``token_expired`` /
      ``signature_verification_failed`` / ``token_not_yet_valid`` /
      ``malformed_jws`` (structural break: non-JWT bearer prefix,
      wrong segment count, base64 garbage — caught by authlib's
      :class:`~authlib.jose.errors.DecodeError`), with a residual
      ``invalid_token`` for the small set of failures that aren't
      :class:`DecodeError` and still don't admit a specific code
      (``alg: none`` rejection via :class:`UnsupportedAlgorithmError`,
      future :class:`JoseError` subclasses, post-refresh kid miss).
    * ``log_fields`` — diagnostic value(s) for the structlog event
      (expected audience / issuer, missing-claim name, exception class).
      **Never** echoed in the response body. Mirrors the
      ``malformed_tenant_claim`` body-vs-log split: public callers see
      the code, operators with log access see the full picture
      (RFC 6750 §3.1 — the resource server SHOULD NOT include details
      that aren't well-defined error codes in the body).

    Pre-G0.9.1-T12 every authlib decode failure collapsed to one
    opaque ``invalid_token``; an operator chasing a 401 had to mint
    side-by-side tokens to discover which check fired (consumer
    Addendum II walls #2 + #3). The classifier mirrors the existing
    tenant-claim extractors' pattern.
    """
    # ExpiredTokenError comes first so a token that is *both* expired
    # and (e.g.) audience-mismatched surfaces the expiry — operators
    # rotate tokens far more often than they reconfigure audiences and
    # the expired-token path is by far the most common 401 reason in
    # healthy production.
    if isinstance(exc, ExpiredTokenError):
        return "token_expired", {"reason": "exp_in_past_beyond_leeway"}
    if isinstance(exc, BadSignatureError):
        return "signature_verification_failed", {"reason": "jws_signature_mismatch"}
    if isinstance(exc, InvalidClaimError):
        return _classify_invalid_claim(
            exc,
            expected_audience=expected_audience,
            expected_issuer=str(settings.keycloak_issuer_url),
        )
    if isinstance(exc, MissingClaimError):
        return _classify_missing_claim(exc)
    if isinstance(exc, InvalidTokenError):
        # Authlib raises bare ``InvalidTokenError`` (no claim name) for
        # ``nbf`` / ``iat`` in the future. Surface as a distinct
        # ``token_not_yet_valid`` — operationally that means a clock
        # somewhere is wrong (Keycloak or the client), a very different
        # remediation from any other failure mode.
        return "token_not_yet_valid", {"reason": "nbf_or_iat_in_future_beyond_leeway"}
    if isinstance(exc, DecodeError):
        # Structural break (truncated compact JWS, non-JWT bearer prefix
        # like ``Bearer not-a-real-jwt``, wrong segment count, base64
        # garbage). No claim semantics, but the remediation is distinct
        # from the claim-failure codes: the operator's CLI / MCP client
        # is sending something that isn't a JWT at all. Promoting from
        # the residual ``invalid_token`` to the specific ``malformed_jws``
        # closes the wall #2 gap the v0.6.0 dogfood signal flagged
        # (G0.13-T1 #1131): the consumer's ``Bearer not-a-real-jwt``
        # probe still surfaced as bare ``invalid_token`` at v0.6.0
        # because G0.9.1-T12's classifier only covered the claim-stage
        # failures. The log line preserves the authlib description so
        # an operator can tell ``"Invalid input segments length"``
        # (wrong number of dots) from a base64 decode failure.
        return "malformed_jws", {
            "reason": "jws_decode_error",
            "detail": getattr(exc, "description", None) or getattr(exc, "error", None) or str(exc),
        }
    # Catch-all for ``JoseError`` (``alg: none`` rejection via
    # :class:`~authlib.jose.errors.UnsupportedAlgorithmError`, future
    # authlib subclasses). Exception class name lands in the log so an
    # operator can grep the specific authlib failure even though the
    # public code collapses to ``invalid_token``. Genuinely structural
    # JWS failures (``DecodeError``) are handled above with the more
    # specific ``malformed_jws`` code.
    return "invalid_token", {"reason": "jose_error", "exception": type(exc).__name__}


def _raise_decode_401(
    exc: BaseException,
    settings: Settings,
    *,
    expected_audience: str,
) -> NoReturn:
    """Classify *exc*, emit the structured structlog event, raise 401.

    The detail code goes into the 401 response body; the diagnostic
    fields go into the structlog event. Mirrors the
    ``malformed_tenant_claim`` body-vs-log split: public callers see
    only the code, operators with log access see the full picture.
    """
    detail_code, log_fields = _classify_decode_error(
        exc,
        settings,
        expected_audience=expected_audience,
    )
    log = structlog.get_logger(__name__)
    log.warning(detail_code, **log_fields)
    raise _http_401(detail_code) from exc


def _extract_bearer_token(authorization: str | None) -> str:
    """Return the bare token from ``Authorization: Bearer <token>``.

    Raises 401 ``missing_token`` for any header shape that isn't a
    well-formed Bearer credential, including the empty-token edge case
    (``Bearer    `` with whitespace only).
    """
    if not authorization or not authorization.startswith("Bearer "):
        raise _http_401("missing_token")
    token = authorization.removeprefix("Bearer ").strip()
    if not token:
        raise _http_401("missing_token")
    return token


def _peek_kid(token: str) -> str | None:
    """Return the ``kid`` from a compact JWS header without verifying anything.

    Reads only the base64url-encoded header segment to key the negative
    cache. No signature and no claim is trusted here — the actual
    security decision still runs through full signature + claim
    verification in :func:`_decode_with_jwks`; this is a lookup key, not
    an authorization input. Returns ``None`` for any token whose header
    can't be parsed or omits a string ``kid`` (such a token fails through
    the unchanged ``malformed_jws`` / kid-miss paths).
    """
    try:
        header_segment = token.split(".", 1)[0]
        padded = header_segment + "=" * (-len(header_segment) % 4)
        decoded = base64.urlsafe_b64decode(padded)
        header = json.loads(decoded)
    except ValueError:
        # Covers bad base64 (binascii.Error), bad UTF-8
        # (UnicodeDecodeError) and non-JSON (JSONDecodeError) — all
        # ValueError subclasses — so a malformed header keys no cache.
        return None
    if not isinstance(header, dict):
        return None
    kid = header.get("kid")
    return kid if isinstance(kid, str) else None


def _is_known_missing_kid(kid: str, now: float) -> bool:
    """Return True if *kid* is in the negative cache and its entry is fresh.

    Expired entries are evicted on access so a ``kid`` Keycloak later
    publishes recovers after ``_NEGATIVE_KID_TTL_SECONDS``. A fresh hit
    is moved to the MRU end so the bounded cache keeps the actively
    replayed bad keys.
    """
    inserted = _negative_kids.get(kid)
    if inserted is None:
        return False
    if now - inserted >= _NEGATIVE_KID_TTL_SECONDS:
        del _negative_kids[kid]
        return False
    _negative_kids.move_to_end(kid)
    return True


def _remember_missing_kid(kid: str, now: float) -> None:
    """Record *kid* as confirmed-absent, bounding the cache by size (LRU)."""
    _negative_kids[kid] = now
    _negative_kids.move_to_end(kid)
    while len(_negative_kids) > _NEGATIVE_KID_CACHE_MAX:
        _negative_kids.popitem(last=False)


async def _reserve_forced_refresh() -> bool:
    """Return True when a forced JWKS refresh is permitted right now.

    Records the reservation timestamp under ``_jwks_lock`` so a wave of
    concurrent unknown-``kid`` requests reserves at most one refresh per
    cooldown window; every later request in the window gets False and
    fails closed. ``-inf`` initial state (and after a cache clear) makes
    the first forced refresh always succeed, preserving the bounded
    single-retry and genuine-rotation contracts.
    """
    global _last_forced_refresh_at
    async with _jwks_lock:
        now = time.monotonic()
        if now - _last_forced_refresh_at < _FORCE_REFRESH_COOLDOWN_SECONDS:
            return False
        _last_forced_refresh_at = now
        return True


async def _decode_with_kid_rotation(
    token: str,
    settings: Settings,
    *,
    expected_audience: str,
) -> Any:
    """Decode *token* against the cached JWKS, refreshing once on a kid miss.

    The first ``_fetch_jwks`` call serves the cached keyset (or fetches
    one if the cache is empty). authlib raises ``ValueError`` (currently
    with the message ``"Key not found"``) when the JWT's ``kid`` is
    absent from the keyset — but the message is an internal detail and
    has changed across authlib releases. We deliberately do **not**
    string-match on it: any ``ValueError`` from ``_decode_with_jwks``
    triggers a single, bounded refresh-and-retry. Other decoding errors
    (signature, claims, structure) fail fast through
    :func:`_raise_decode_401`, which classifies the authlib exception
    into a specific 401 ``detail`` code (G0.9.1-T12 / #797).

    The retry budget is exactly one — a second ``ValueError`` after the
    forced JWKS refresh is treated as a hard 401, preventing an
    infinite-refresh loop on a token whose ``kid`` truly does not exist.

    The forced refresh is additionally bounded *across* requests (S22 /
    #310): a bounded negative cache of ``kid`` values confirmed absent from a
    freshly-fetched keyset, plus a cooldown that refuses a second live
    refresh within the window, so a stream of unsigned bearer tokens
    carrying random ``kid`` headers forces at most one Keycloak
    discovery+JWKS round-trip per window rather than one per request. A
    genuine key rotation still refreshes once and authenticates because
    it arrives well after the last forced refresh. Both the chassis and
    MCP chains inherit the bound through this shared decoder.

    ``expected_audience`` is forwarded to :func:`_decode_with_jwks` so
    callers (chassis ``verify_jwt`` vs MCP ``verify_mcp_jwt``) can
    enforce different audiences against the same JWKS + issuer pair.
    """
    try:
        jwks = await _fetch_jwks()
    except (httpx.HTTPError, KeyError):
        # JWKS unreachable surfaces as a credentials failure (401),
        # not 5xx; /ready will flap on the same root cause via the
        # readiness probe.
        raise _http_401("jwks_unavailable") from None

    try:
        return _decode_with_jwks(token, jwks, settings, expected_audience=expected_audience)
    except ValueError:
        # Treat *any* ValueError as a kid-miss signal — the message
        # ("Key not found") is authlib-internal and not part of any
        # stable contract. Fall through to refresh-and-retry.
        pass
    except _AUTHLIB_DECODE_ERRORS as exc:
        _raise_decode_401(exc, settings, expected_audience=expected_audience)

    # Kid miss → refresh once and retry, but bound the forced re-fetch so
    # a stream of unknown-``kid`` tokens can't drive one Keycloak
    # round-trip per request (S22 / #310). Two guards gate the refresh:
    #   1. a bounded negative cache short-circuits a ``kid`` already
    #      confirmed absent from a freshly-fetched keyset;
    #   2. a cooldown refuses a *second* live refresh within the window.
    kid = _peek_kid(token)
    if kid is not None and _is_known_missing_kid(kid, time.monotonic()):
        raise _http_401("invalid_token")

    if not await _reserve_forced_refresh():
        # A forced refresh already ran inside the cooldown window; fail
        # closed instead of hammering Keycloak once per unknown-kid
        # request. A genuine rotation retries successfully once the
        # window elapses (a real rotation is spaced well past it).
        raise _http_401("invalid_token")

    try:
        jwks = await _fetch_jwks(force_refresh=True)
    except (httpx.HTTPError, KeyError):
        raise _http_401("jwks_unavailable") from None

    try:
        return _decode_with_jwks(token, jwks, settings, expected_audience=expected_audience)
    except ValueError as retry_exc:
        # A second ValueError after the forced refresh means the kid
        # truly is not in the JWKS — fail-closed as a structural
        # ``invalid_token`` (no claim-level diagnostic to surface).
        # Remember it so a replay is short-circuited without a refresh.
        if kid is not None:
            _remember_missing_kid(kid, time.monotonic())
        raise _http_401("invalid_token") from retry_exc
    except _AUTHLIB_DECODE_ERRORS as retry_exc:
        _raise_decode_401(retry_exc, settings, expected_audience=expected_audience)


#: The 401 detail for a login without a ``tenant_id`` claim (#3872). It
#: keeps the ``missing_tenant_claim`` code as the prefix, like
#: ``multiple_role_groups``, so a log grep or a prefix match still works.
#: The text names the usual cause (the person is in no role group) and
#: the guide, because logging in again does not fix it.
_MISSING_TENANT_CLAIM_DETAIL = (
    "missing_tenant_claim: this login has no tenant. Usually the person is in "
    "no MEHO role group, or the realm has no tenant-id mapper. Ask your admin "
    "to put you in exactly one role group, then log in again. Guide: "
    "https://evoila.github.io/meho/latest/guides/tenant-bootstrap/"
)


def _extract_tenant_id(claims: Any, settings: Settings) -> UUID:
    """Pull ``tenant_id`` out of *claims* and parse it as a :class:`UUID`.

    Two distinct failure modes, each surfaced with its own structlog
    event so an operator chasing a 401 can tell whether the issuer's
    protocol-mapper is missing the claim entirely (``missing_tenant_claim``,
    fix the Keycloak realm) or is emitting a value that isn't a UUID
    (``malformed_tenant_claim``, fix the mapper's value expression).

    The bare claim value is included in the malformed log line — it is
    a value the trusted issuer signed, so it belongs to the issuer's
    claim namespace, not to the caller. The configured claim *name* is
    always logged so operators with non-default ``JWT_TENANT_CLAIM_NAME``
    can grep their settings without re-deriving the contract.
    """
    log = structlog.get_logger(__name__)
    claim_name = settings.jwt_tenant_claim_name
    raw = claims.get(claim_name)
    if raw is None:
        log.warning("missing_tenant_claim", claim_name=claim_name)
        raise _http_401(_MISSING_TENANT_CLAIM_DETAIL)
    try:
        return UUID(raw) if isinstance(raw, str) else UUID(str(raw))
    except (ValueError, TypeError, AttributeError) as exc:
        log.warning(
            "malformed_tenant_claim",
            claim_name=claim_name,
            value=raw,
        )
        raise _http_401("malformed_tenant_claim") from exc


def _extract_tenant_role(claims: Any, settings: Settings) -> TenantRole:
    """Pull ``tenant_role`` out of *claims* and resolve it to a :class:`TenantRole`.

    Like :func:`_extract_tenant_id`, distinguishes the two failure
    modes via separate structlog events
    (``missing_tenant_role_claim`` vs ``unknown_tenant_role``) so the
    on-call telemetry maps cleanly to remediation: the first means the
    Keycloak role-mapper isn't installed; the second means the realm
    is emitting a role string outside the closed v0.2 enum (likely a
    typo or a future role that needs the enum widened first).
    """
    log = structlog.get_logger(__name__)
    claim_name = settings.jwt_tenant_role_claim_name
    raw = claims.get(claim_name)
    if raw is None:
        log.warning("missing_tenant_role_claim", claim_name=claim_name)
        raise _http_401("missing_tenant_role_claim")
    try:
        return TenantRole(raw)
    except ValueError as exc:
        log.warning(
            "unknown_tenant_role",
            claim_name=claim_name,
            value=raw,
        )
        raise _http_401("unknown_tenant_role") from exc


#: A tenant's short name: lowercase letters, digits and dashes
#: (``docs/decisions/2026-10-28-several-tenants-per-person.md``).
_TENANT_NAME_RE = re.compile(r"[a-z0-9-]+")


def parse_tenant_entry(entry: object) -> TenantMembership | None:
    """Parse one ``<tenant-uuid>:<tenant>:<RoleGroup>`` entry.

    Returns ``None`` for a bad entry: not a string, not three parts, a
    bad UUID, a bad tenant name, or an unknown group kind.
    """
    if not isinstance(entry, str):
        return None
    parts = entry.split(":")
    if len(parts) != 3:
        return None
    raw_id, name, raw_group = parts
    if _TENANT_NAME_RE.fullmatch(name) is None:
        return None
    try:
        return TenantMembership(tenant_id=UUID(raw_id), name=name, group=RoleGroup(raw_group))
    except ValueError:
        return None


def _extract_tenants(
    claims: Any, settings: Settings, principal_kind: PrincipalKind
) -> tuple[TenantMembership, ...]:
    """Read the person's tenants from the ``meho_tenants`` claim (#5236).

    The claim is optional. No claim gives ``()``. A value that is not a
    list gives ``()`` and logs ``malformed_tenants_claim``. Inside the
    list, a bad entry is left out and logs ``malformed_tenant_entry``;
    the other entries stay, in token order. Two entries for the same
    tenant are both kept here: the one-group-per-tenant rule belongs to
    the step that picks the current tenant.

    A machine login (agent, service, runner) always gets ``()``, even
    when its token carries the claim: a machine stays in its one tenant.

    The entries come from the trusted issuer's signed token, so they are
    safe to log. When the result is not empty, :func:`_operator_from_claims`
    takes the tenant, role, ``approver`` and ``self_approver`` from it
    instead of the flat claims (#5239, #3327).
    """
    if principal_kind in MACHINE_PRINCIPAL_KINDS:
        return ()
    claim_name = settings.jwt_tenants_claim_name
    raw = claims.get(claim_name)
    if raw is None:
        return ()
    log = structlog.get_logger(__name__)
    if not isinstance(raw, list):
        log.warning("malformed_tenants_claim", claim_name=claim_name, reason="not_a_list")
        return ()
    tenants: list[TenantMembership] = []
    for entry in raw:
        membership = parse_tenant_entry(entry)
        if membership is None:
            log.warning("malformed_tenant_entry", claim_name=claim_name, entry=entry)
            continue
        tenants.append(membership)
    return tuple(tenants)


#: Claim the Keycloak group-membership mapper writes (the ``groups-claim``
#: mapper of the shipped realm). Fixed here rather than in Settings: the
#: five-group login recipe fixes the claim name.
_GROUPS_CLAIM_NAME: str = "groups"


def _group_key(name: str) -> str:
    """Return the form of a group name that MEHO compares.

    The group-membership mapper can send plain names or full paths
    (``/MEHO-Operators``), so a leading ``/`` is dropped. Upper and lower
    case do not count: ``meho-operators`` is the same group as
    ``MEHO-Operators``.
    """
    return name.lstrip("/").casefold()


def _role_groups_in_token(claims: Any, settings: Settings) -> list[str]:
    """Return the role groups the token's ``groups`` claim names.

    A token group is a role group when :func:`_group_key` gives the same
    key as a name in :attr:`Settings.jwt_role_groups`. Each group is
    listed once, in the order of that setting, with the name as the
    token spells it, so the 401 message and the log event are stable and
    show the names the admin sees in Keycloak.
    """
    raw = claims.get(_GROUPS_CLAIM_NAME)
    if not isinstance(raw, list):
        return []
    return role_groups_of(raw, settings)


def role_groups_of(groups: Iterable[object], settings: Settings) -> list[str]:
    """Return the role groups that *groups* names, by the rule of the ``groups`` claim.

    :func:`_role_groups_in_token` reads the claim with it. A name that is
    not a string is left out.
    """
    names: dict[str, str] = {}
    for item in groups:
        if isinstance(item, str):
            names.setdefault(_group_key(item), item.lstrip("/"))
    found: list[str] = []
    for group in settings.jwt_role_groups:
        name = names.pop(_group_key(group), None)
        if name is not None:
            found.append(name)
    return found


def _reject_multiple_role_groups(claims: Any, settings: Settings) -> None:
    """Refuse a token whose ``groups`` claim names more than one role group.

    A person must be in exactly one of the MEHO login groups
    (``docs/decisions/login-role-groups.md``, #4594). In two, Keycloak
    copies ``tenant_role`` from whichever group it finds first, so the
    person would get an unpredictable role. The 401 names the groups
    it found, because the company admin who put the person there will
    not know the rule. Tokens without a ``groups`` claim (service
    accounts, agents, check runners) pass through untouched. The group
    names come from the trusted issuer's signed token, so they are safe
    to log and to echo back to the caller.
    """
    groups = _role_groups_in_token(claims, settings)
    if len(groups) < 2:
        return
    log = structlog.get_logger(__name__)
    log.warning("multiple_role_groups", claim_name=_GROUPS_CLAIM_NAME, groups=groups)
    raise _http_401(
        f"multiple_role_groups: this login is in {len(groups)} MEHO role groups "
        f"({', '.join(groups)}). A person must be in exactly one of these groups. "
        "Ask your admin to keep you in one group only."
    )


def _is_service_account_token(claims: Any, settings: Settings) -> bool:
    """Positively identify an IdP service-account (client-credentials) token.

    Fix for #3178. An OAuth2 ``client_credentials`` grant carries no
    interactive user, so an IdP mints the client its own *service account*
    identity. Keycloak names that identity deterministically —
    ``service-account-<clientId>`` — and stamps it on the username claim
    (default ``preferred_username``). That naming is a documented Keycloak
    invariant (the prefix is reserved for service-account users), so a
    username claim bearing the configured prefix is an **explicit positive
    marker** of a service-account token, not a fuzzy heuristic.

    Fail-closed by construction (this is the policy path): the function
    returns ``True`` **only** on a positive prefix match, so a token this
    marker cannot identify falls through in :func:`_extract_principal_kind`
    to the marker-independent :func:`_is_client_credentials_token` shape
    test (security review S11), and only then to the ``user`` default. That
    backstop matters: a prefix-marker false negative is safe **only**
    because the shape test catches the client-credentials token it missed —
    on its own it is *not* safe, because a ``user``-classified principal
    in the web interface runs a ``caution`` op at once, where a service
    principal waits unless a standing grant covers the op (#3152, #3980).
    A false positive, conversely,
    would silently upgrade an ordinary user into the unattended-dispatch
    surface, so this marker must stay a positive prefix signal only. An
    empty configured prefix disables *this* marker; the shape test still
    classifies a real client-credentials token as ``service``, while an
    ordinary user stays ``user`` unless it carries an explicit
    ``principal_kind`` claim.

    Both the claim name (``JWT_SERVICE_ACCOUNT_USERNAME_CLAIM``) and the
    prefix (``JWT_SERVICE_ACCOUNT_USERNAME_PREFIX``) are configurable so a
    realm that surfaces the marker differently is accommodated without a
    code change — mirroring the configurable-claim convention every other
    extractor here follows.
    """
    prefix = settings.jwt_service_account_username_prefix
    if not prefix:
        return False
    username = claims.get(settings.jwt_service_account_username_claim)
    return isinstance(username, str) and username.startswith(prefix)


#: Claims Keycloak stamps on a token minted from an *interactive* user
#: session (authorization-code / direct-access grants) and never on a pure
#: ``client_credentials`` token, which creates no user session. Their
#: absence — paired with a positive client-identity claim — positively marks
#: a non-interactive service token (standard OIDC / RFC 9068 claim names, not
#: realm-configurable, so they are fixed here rather than in Settings).
_INTERACTIVE_SESSION_CLAIMS: tuple[str, ...] = ("auth_time", "session_state", "sid")


def _is_client_credentials_token(claims: Any) -> bool:
    """Positively identify a non-interactive client-credentials token by *shape*.

    Fail-close backstop for the #3152 gate (security review S11). The #3178
    username-prefix marker (:func:`_is_service_account_token`) is the
    *preferred* service-account signal, but it is disabled outright by an
    empty ``JWT_SERVICE_ACCOUNT_USERNAME_PREFIX`` and silent when a realm
    omits or renames the ``preferred_username`` mapper — leaving a
    client-credentials principal to default to ``user`` and auto-execute the
    mutating ``caution`` / ``dangerous`` ops a ``service`` classification
    would park.

    This marker keys on the token shape instead, independent of the username
    mapper: an OAuth2 ``client_credentials`` grant carries a client-identity
    claim (``azp`` — the authorized party — or the RFC 9068 ``client_id``)
    but no interactive user session, so it never carries the session claims
    Keycloak stamps on an authorization-code / direct-grant token
    (:data:`_INTERACTIVE_SESSION_CLAIMS`). A positive client-identity claim
    together with the absence of **every** interactive-session claim is a
    positive signal of a non-interactive service token.

    Fail-closed by construction: it returns ``True`` only on that positive
    shape. An interactive human token always carries a session claim, so it
    is never upgraded — it stays a ``user``. A
    degenerate token with no client-identity claim stays ``user`` too (the
    absence of session claims alone never upgrades).
    """
    has_client_identity = any(
        isinstance(claims.get(name), str) and claims.get(name) for name in ("azp", "client_id")
    )
    if not has_client_identity:
        return False
    return not any(claims.get(name) is not None for name in _INTERACTIVE_SESSION_CLAIMS)


def _extract_client_id(
    claims: Any,
    settings: Settings,
    principal_kind: PrincipalKind = PrincipalKind.USER,
) -> str | None:
    """Recover the OAuth ``clientId`` of a client-credentials / agent token.

    Two recovery paths, tried in order:

    1. **Service-account username marker (#3178).** Keycloak names a
       client's service-account user ``service-account-<clientId>`` and stamps
       it on the username claim (the same marker :func:`_is_service_account_token`
       keys on). Stripping the configured prefix recovers the ``clientId``,
       which for a paired add-on equals ``addon_pairing.keycloak_client_id`` —
       the seam the #3028 add-on parent-linkage matches a dispatch's principal
       against. This path is unchanged, so ``service`` principals keep their
       exact prior value.

    2. **Standard client-identity claim for agents and services (#3795,
       #3446).** A registered agent client authenticates via
       ``client_credentials`` and carries **no** ``preferred_username`` marker
       (it has no ``profile`` scope), so path 1 yields nothing and its
       ``clientId`` (``agent:<name>``) would otherwise be lost. For
       ``principal_kind == agent``, fall back to the standard ``azp``
       (authorized party) / RFC 9068 ``client_id`` claim, which Keycloak
       populates with the very ``clientId`` an ``agent_permission`` grant is
       keyed on (``AgentPrincipal.keycloak_client_id``). Surfacing it is what
       lets :func:`~meho_backplane.auth.permissions.resolve_verdict` match a
       grant to the token whose ``sub`` is the service-account UUID. The same
       fallback applies to ``principal_kind == service`` (#3446): a
       client-credentials token the marker-independent shape test
       (:func:`_is_client_credentials_token`) classified as ``service`` has,
       by construction, an ``azp`` / ``client_id`` claim but no marker, and
       without its ``clientId`` the #3028 / #3446 audit parent-linkage could
       not open an orchestration run for it. The claim is verified (it is
       part of the signed token), so it is as trustworthy as the marker.

    Returns ``None`` for an interactive user, a ``runner`` client whose
    username lacks the #3178 marker (or whose realm disabled the marker with
    an empty prefix), and an agent or service token carrying neither the
    marker nor ``azp`` / ``client_id``. The claim fallback is gated on
    ``principal_kind`` so no ``user`` / ``runner`` token changes its
    ``client_id`` value: a human's ``azp`` is the public login client, never
    a service identity.
    """
    prefix = settings.jwt_service_account_username_prefix
    if prefix:
        username = claims.get(settings.jwt_service_account_username_claim)
        if isinstance(username, str) and username.startswith(prefix):
            return username[len(prefix) :] or None
    # Agent clients (client_credentials, no profile scope) carry the clientId
    # only in the standard authorized-party / client_id claim, never in the
    # #3178 username marker (#3795). A service token classified by shape alone
    # is in the same position (#3446). Gate on those two kinds so user /
    # runner tokens keep their prior ``client_id`` (None or the marker value).
    if principal_kind in (PrincipalKind.AGENT, PrincipalKind.SERVICE):
        for claim_name in ("azp", "client_id"):
            value = claims.get(claim_name)
            if isinstance(value, str) and value:
                return value
    return None


def _extract_principal_kind(claims: Any, settings: Settings) -> PrincipalKind:
    """Extract ``principal_kind`` from *claims*.

    G11.2-T1 (#815): the ``principal_kind`` claim is **optional**. An
    **explicit** claim always wins — including an explicit ``user`` — and
    only the three enum values ``user`` / ``service`` / ``agent`` (plus the
    ``runner`` kind) are accepted; a claim that is **present but
    unrecognised** is logged and rejected with a 401
    (``unknown_principal_kind``), mirroring :func:`_extract_tenant_role`'s
    unknown-role handling at this layer. ``principal_kind`` is the
    discriminator agent-vs-human authorization branches on (per-kind
    permission model, approval gate, agent dispatch), so silently coercing
    an issuer-signed value the enum doesn't model to the human-user default
    would be a fail-open authorization decision. A realm that emits a
    custom kind needs the enum widened first — exactly like an out-of-enum
    ``tenant_role``.

    When the claim is **absent**, the classification is inferred (#3178,
    security review S11): an IdP service-account (client-credentials) token
    resolves to ``service`` so the #3152 standing-grants gate evaluates it,
    and any other token falls back to the pre-G11.2 human-``user`` default
    (which keeps every existing human-operator token working without a
    Keycloak mapper update). Two positive markers are consulted, either
    sufficient: the #3178 username-prefix marker
    (:func:`_is_service_account_token`), and — because that marker is
    disabled by an empty prefix and silent when the ``preferred_username``
    mapper is absent or renamed — the marker-independent token-shape test
    (:func:`_is_client_credentials_token`, S11) that classifies a
    client-credentials token by its ``azp`` / ``client_id`` claim and the
    absence of interactive-session claims. The inference runs **only** for
    the absent-claim case and only *upgrades* on a positive marker, so it
    never overrides an explicit claim and never downgrades — the fail-closed
    direction for the policy path.

    The claim name is configurable via ``JWT_PRINCIPAL_KIND_CLAIM_NAME``
    (default ``principal_kind``) in :class:`~meho_backplane.settings.Settings`
    so realms that surface the discriminator under a different attribute
    can be accommodated without code changes.
    """
    claim_name = settings.jwt_principal_kind_claim_name
    raw = claims.get(claim_name)
    if raw is None:
        # Claim absent. An explicit Keycloak ``principal_kind`` mapper is
        # the canonical way to set this, but a client-credentials client
        # often lacks it — so positively test for a service-account token
        # before defaulting to the legacy human-``user`` fallback. Either
        # the #3178 username-prefix marker or the marker-independent
        # token-shape test (S11, correct when the prefix is cleared or the
        # ``preferred_username`` mapper is absent/renamed) is sufficient.
        if _is_service_account_token(claims, settings) or _is_client_credentials_token(claims):
            return PrincipalKind.SERVICE
        return PrincipalKind.USER
    try:
        return PrincipalKind(raw)
    except ValueError as exc:
        log = structlog.get_logger(__name__)
        log.warning(
            "unknown_principal_kind",
            claim_name=claim_name,
            value=raw,
        )
        raise _http_401("unknown_principal_kind") from exc


def _extract_capabilities(claims: Any, settings: Settings) -> frozenset[str]:
    """Extract the tenant-provisioned capability set from *claims*.

    G4.5-T1 (#1519): the ``capabilities`` claim is **optional** and
    **fail-closed**. It carries the capability keys the operator's
    tenant has provisioned (the meho-docs add-on, future add-ons); the
    MCP registry filters capability-gated tools against this set both at
    ``tools/list`` (true absence) and ``tools/call`` (403). A token that
    carries no claim — or a malformed one — resolves to the empty set,
    so capability-gated tools are simply *absent* for that operator. The
    fail-closed direction is deliberate: a missing/garbage capability
    claim must never *grant* a gated capability, but it also must not
    lock the operator out of un-gated tools (so it is not a 401, unlike
    a missing tenant claim).

    Accepted shapes:

    * **absent** → empty set (pre-G4.5 tokens, tenants with no add-on).
    * **list of strings** → the canonical Keycloak protocol-mapper
      shape for a multivalued claim. Non-string entries are dropped and
      logged; the surviving strings form the set.
    * **single string** → coerced to a one-element set, tolerating a
      realm that emits a scalar mapper for a single provisioned add-on.

    Any other JSON type (number, object, bool) is logged under
    ``malformed_capabilities_claim`` and resolves to the empty set.

    The claim name is configurable via ``JWT_CAPABILITIES_CLAIM_NAME``
    (default ``capabilities``) so realms that surface provisioning under
    a different attribute are accommodated without a code change.
    """
    claim_name = settings.jwt_capabilities_claim_name
    raw = claims.get(claim_name)
    if raw is None:
        return frozenset()
    if isinstance(raw, str):
        return frozenset({raw})
    if isinstance(raw, (list, tuple)):
        values = {item for item in raw if isinstance(item, str)}
        if len(values) != len(raw):
            log = structlog.get_logger(__name__)
            log.warning(
                "malformed_capabilities_claim",
                claim_name=claim_name,
                reason="non_string_entries_dropped",
            )
        return frozenset(values)
    log = structlog.get_logger(__name__)
    log.warning(
        "malformed_capabilities_claim",
        claim_name=claim_name,
        reason="not_a_string_or_array",
    )
    return frozenset()


def _extract_scopes(claims: Any, settings: Settings) -> frozenset[str]:
    """Extract the session's OAuth 2.0 scope set from *claims*.

    Initiative #3153 / #3154: the ``scope`` claim carries the scopes
    granted to *this session*. It drives the MCP agent-surface filter —
    a session whose set contains ``mcp:admin``
    (:data:`~meho_backplane.mcp.registry.MCP_ADMIN_SCOPE`) additionally
    lists the operator planes; every session sees the working surface.
    The claim is **optional** and **fail-closed**: a token that carries
    no claim — or a malformed one — resolves to the empty set, so the
    session sees only the default working surface. The fail-closed
    direction is deliberate: a missing/garbage scope claim must never
    *grant* an elevation, but (like ``capabilities``) it must not lock the
    operator out of the working surface either, so it is not a 401.

    Accepted shapes:

    * **absent** → empty set (tokens minted without the scope mapper).
    * **space-delimited string** → the RFC 9068 §2.2.3 / RFC 6749 §3.3
      canonical form (``"openid mcp:admin"``). Split on ASCII whitespace;
      empty tokens are dropped.
    * **list of strings** → tolerated for realms whose mapper emits the
      scopes as a JSON array rather than the standard scalar. Non-string
      entries are dropped and logged.

    Any other JSON type (number, object, bool) is logged under
    ``malformed_scope_claim`` and resolves to the empty set.

    The claim name is configurable via ``JWT_SCOPES_CLAIM_NAME`` (default
    ``scope``) so realms that surface the grant under a different attribute
    are accommodated without a code change.
    """
    claim_name = settings.jwt_scopes_claim_name
    raw = claims.get(claim_name)
    if raw is None:
        return frozenset()
    if isinstance(raw, str):
        return frozenset(raw.split())
    if isinstance(raw, (list, tuple)):
        # Count string entries with duplicates preserved: comparing a
        # de-duplicated set against ``len(raw)`` would spuriously report
        # ``non_string_entries_dropped`` for a well-formed array that
        # merely repeats a scope (``["mcp:admin", "mcp:admin"]``). The
        # frozenset still collapses duplicates in the returned value.
        string_items = [item for item in raw if isinstance(item, str)]
        if len(string_items) != len(raw):
            log = structlog.get_logger(__name__)
            log.warning(
                "malformed_scope_claim",
                claim_name=claim_name,
                reason="non_string_entries_dropped",
            )
        return frozenset(string_items)
    log = structlog.get_logger(__name__)
    log.warning(
        "malformed_scope_claim",
        claim_name=claim_name,
        reason="not_a_string_or_array",
    )
    return frozenset()


def _realm_access_has_platform_admin_role(claims: Any, role_name: str) -> bool:
    """Return whether *role_name* is present in the token's realm roles.

    The realm roles live under ``claims["realm_access"]["roles"]`` — the
    list a Keycloak realm emits under its default roles scope. The match
    is **exact string equality**: ``role_name`` must appear verbatim in
    the list; a prefix or substring never grants (``meho-admin`` does not
    match ``meho-admins``).

    Fail-closed on every malformed shape: a missing ``realm_access``, a
    ``realm_access`` that is not an object, a missing ``roles``, or a
    ``roles`` that is not a list of strings all resolve to ``False`` — a
    malformed structure must never *grant* the cross-tenant capability. A
    present-but-malformed structure is logged under
    ``malformed_platform_admin_realm_access`` (mirroring
    ``malformed_platform_admin_claim``).
    """
    realm_access = claims.get("realm_access")
    if realm_access is None:
        return False
    if not isinstance(realm_access, dict):
        log = structlog.get_logger(__name__)
        log.warning(
            "malformed_platform_admin_realm_access",
            role_name=role_name,
            reason="realm_access_not_an_object",
        )
        return False
    roles = realm_access.get("roles")
    if roles is None:
        return False
    if not isinstance(roles, list) or not all(isinstance(r, str) for r in roles):
        log = structlog.get_logger(__name__)
        log.warning(
            "malformed_platform_admin_realm_access",
            role_name=role_name,
            reason="roles_not_a_list_of_strings",
        )
        return False
    return role_name in roles


def _extract_platform_admin(claims: Any, settings: Settings) -> bool:
    """Extract the cross-tenant ``platform_admin`` flag from *claims*.

    The ``platform_admin`` capability is **optional** and
    **fail-closed**: a token that carries neither source resolves to
    ``False``. This function reads the two sources only; the caller
    keeps the value for a person only, so an agent, service or runner
    login never holds the fact, whatever its token says. The flag is
    orthogonal to :class:`~meho_backplane.auth.operator.TenantRole`; it
    marks a genuine platform / cross-tenant operator, the substrate a
    later cross-tenant authorization gate checks so that ``tenant_admin``
    *rank* alone never confers cross-tenant reach.

    Two sources are OR-combined:

    1. **Boolean claim** (always active). The claim named by
       ``JWT_PLATFORM_ADMIN_CLAIM_NAME`` (default ``platform_admin``)
       carrying a JSON boolean ``true`` / ``false`` or the case-
       insensitive strings ``"true"`` / ``"false"`` (for realms whose
       mapper emits the claim as a string). Only an explicit truthy value
       grants; every other shape (absent, ``null``, a number, an object,
       an unrecognised string) fails closed to ``False`` and a present-
       but-malformed value is logged under ``malformed_platform_admin_claim``.

    2. **Realm role** (active only when ``JWT_PLATFORM_ADMIN_ROLE_NAME``
       is set). Many Keycloak realms express admin authority as a realm
       role emitted under ``realm_access.roles`` rather than a dedicated
       boolean mapper. When the setting is set, the flag also grants if
       that exact role name is present in the token's realm roles. When
       the setting is **unset** (the default), this source is inert and
       behaviour is exactly source 1 — no ``realm_access`` inspection and
       no new log events. See
       :func:`_realm_access_has_platform_admin_role` for the fail-closed
       shape handling.
    """
    claim_name = settings.jwt_platform_admin_claim_name
    raw = claims.get(claim_name)
    if isinstance(raw, bool):
        if raw:
            return True
    elif isinstance(raw, str) and raw.strip().lower() in {"true", "false"}:
        if raw.strip().lower() == "true":
            return True
    elif raw is not None:
        log = structlog.get_logger(__name__)
        log.warning(
            "malformed_platform_admin_claim",
            claim_name=claim_name,
            reason="not_a_boolean",
        )

    role_name = settings.jwt_platform_admin_role_name
    if role_name is None:
        return False
    return _realm_access_has_platform_admin_role(claims, role_name)


#: The old default group that MEHO reads as Readers.
_OLD_APPROVERS_GROUP: str = "MEHO-Approvers"


def _old_group(
    claims: Any,
    settings: Settings,
    principal_kind: PrincipalKind,
    tenants: tuple[TenantMembership, ...],
) -> RoleGroup | None:
    """The old login group (SA-Operators or Approvers) of the start tenant, or ``None``.

    It gives no right. A routing entry that names an old kind matches only
    its members.

    * A machine login: ``None``.
    * A token with a tenant list: the group of the first entry, when it is
      an old kind. A list that MEHO could not read gives ``None``.
    * A token without a tenant list: the ``groups`` claim. The group
      ``JWT_SELF_APPROVER_GROUP`` (default ``MEHO-SA-Operators``) gives
      ``SA-Operators``, ``MEHO-Approvers`` gives ``Approvers``. A leading
      ``/`` and upper or lower case do not count; a sub-group does not
      match. A ``groups`` claim that is not a list of texts gives ``None``.
    """
    if principal_kind in MACHINE_PRINCIPAL_KINDS:
        return None
    if settings.jwt_tenants_claim_name in claims:
        return old_group_of(tenants[0].group) if tenants else None
    raw = claims.get(_GROUPS_CLAIM_NAME)
    if not isinstance(raw, list) or not all(isinstance(item, str) for item in raw):
        return None
    names = {_group_key(item) for item in raw}
    if _group_key(settings.jwt_self_approver_group) in names:
        return RoleGroup.SA_OPERATORS
    if _group_key(_OLD_APPROVERS_GROUP) in names:
        return RoleGroup.APPROVERS
    return None


#: The claim that marks a login that may only import knowledge (#5728).
KB_IMPORT_ONLY_CLAIM: str = "kb_import_only"
#: The claim that marks a login that may only export knowledge (#5730).
KB_EXPORT_ONLY_CLAIM: str = "kb_export_only"


def _extract_kb_import_only(claims: Any) -> bool:
    """Return whether the token may only import knowledge (#5728).

    See :func:`_extract_limiting_flag` for how the value is read.
    """
    return _extract_limiting_flag(claims, KB_IMPORT_ONLY_CLAIM)


def _extract_kb_export_only(claims: Any) -> bool:
    """Return whether the token may only export knowledge (#5730).

    See :func:`_extract_limiting_flag` for how the value is read.
    """
    return _extract_limiting_flag(claims, KB_EXPORT_ONLY_CLAIM)


def _extract_limiting_flag(claims: Any, claim_name: str) -> bool:
    """Read a claim that limits the login to one route.

    The claim comes from a hardcoded claim mapper on the client.
    No claim, ``false`` or ``"false"`` gives ``False``. ``true`` or
    ``"true"`` gives ``True``. Any other value also gives ``True``: the
    flag takes rights away, so a value MEHO cannot read must keep the
    login limited, not free it. Such a value is logged under
    ``malformed_<claim_name>_claim``.
    """
    raw = claims.get(claim_name)
    if raw is None:
        return False
    if isinstance(raw, bool):
        return raw
    if isinstance(raw, str) and raw.strip().lower() in {"true", "false"}:
        return raw.strip().lower() == "true"
    structlog.get_logger(__name__).warning(
        f"malformed_{claim_name}_claim",
        claim_name=claim_name,
        reason="not_a_boolean",
    )
    return True


#: The claim that marks a login that may only run the conventions drift check.
CONVENTIONS_DRIFT_ONLY_CLAIM: str = "conventions_drift_only"


def _extract_conventions_drift_only(claims: Any) -> bool:
    """Return whether the token may only run the conventions drift check.

    Read like ``kb_import_only``: no claim, ``false`` or ``"false"`` gives
    ``False``; ``true`` or ``"true"`` gives ``True``. Any other value also
    gives ``True``, because the flag takes rights away. Such a value is
    logged under ``malformed_conventions_drift_only_claim``.
    """
    raw = claims.get(CONVENTIONS_DRIFT_ONLY_CLAIM)
    if raw is None:
        return False
    if isinstance(raw, bool):
        return raw
    if isinstance(raw, str) and raw.strip().lower() in {"true", "false"}:
        return raw.strip().lower() == "true"
    structlog.get_logger(__name__).warning(
        "malformed_conventions_drift_only_claim",
        claim_name=CONVENTIONS_DRIFT_ONLY_CLAIM,
        reason="not_a_boolean",
    )
    return True


def _tenants_claim_malformed(claims: Any, settings: Settings) -> bool:
    """Return ``True`` when the ``meho_tenants`` claim is there but not all good.

    A value that is not a list, or a list with any entry that
    :func:`parse_tenant_entry` refuses, counts as malformed;
    :func:`_extract_tenants` already logged that claim or entry and kept
    the good entries for :attr:`Operator.tenants`. The SA-Operators flag
    does not trust such a claim: it stays off in every tenant, also after
    :func:`~meho_backplane.auth.current_tenant.select_current_tenant`
    switches the tenant. No claim gives ``False``.
    """
    if settings.jwt_tenants_claim_name not in claims:
        return False
    raw = claims[settings.jwt_tenants_claim_name]
    return not isinstance(raw, list) or any(parse_tenant_entry(entry) is None for entry in raw)


def _self_approver_from_tenants(
    claims: Any, settings: Settings, tenants: tuple[TenantMembership, ...], tenant_id: UUID
) -> bool:
    """Decide the SA-Operators flag from the ``meho_tenants`` claim as sent.

    The whole claim must be good (:func:`_tenants_claim_malformed`).
    *tenants* holds the good entries of the claim. Exactly one of them
    must name *tenant_id*, and its group must give ``self_approval``.
    """
    if _tenants_claim_malformed(claims, settings):
        return False
    current = [t for t in tenants if t.tenant_id == tenant_id]
    return len(current) == 1 and group_grant(current[0].group).self_approval


def _extract_self_approver(
    claims: Any,
    settings: Settings,
    principal_kind: PrincipalKind,
    tenant_id: UUID,
    tenants: tuple[TenantMembership, ...],
) -> bool:
    """Read whether the login group of *tenant_id* gives self-approval.

    No default group gives it: ``MEHO-SA-Operators`` is read as
    Operators. An Admin approves their own change through the
    ``tenant_admin`` role (:attr:`Operator.may_self_approve`). The flag
    is off by default and fails closed: anything unclear gives ``False``.

    * A machine login (agent, service, runner) always gets ``False``.
    * The token has a ``meho_tenants`` claim (``JWT_TENANTS_CLAIM_NAME``):
      only the list counts. The flag is on when the list has exactly one
      entry for *tenant_id* and that entry's group gives ``self_approval``
      (:func:`~meho_backplane.auth.operator.group_grant`). A claim with
      any bad entry gives ``False``. When the request names another tenant of the list,
      :func:`~meho_backplane.auth.current_tenant.with_membership` reads
      the flag again from that tenant's entry, under the same rule.
    * The token has no ``meho_tenants`` claim: the ``groups`` claim does
      not set the flag; ``JWT_SELF_APPROVER_GROUP`` is not read.

    The flag is only ever read from the signed token, never from a
    request field or header.
    """
    if principal_kind in MACHINE_PRINCIPAL_KINDS:
        return False
    if settings.jwt_tenants_claim_name in claims:
        return _self_approver_from_tenants(claims, settings, tenants, tenant_id)
    return False


def _extract_runner_id(claims: Any, settings: Settings) -> UUID | None:
    """Extract the optional ``runner_id`` claim as a :class:`UUID`.

    Initiative #2415 (#2502): the ``runner_id`` claim carries the
    satellite runner principal's row UUID. It is **optional** at this
    layer — a token that carries no claim resolves to ``None`` so every
    user / service / agent token authenticates unchanged (regression
    contract). A **present** claim must parse as a UUID; a non-UUID value
    is rejected 401 (``malformed_runner_id_claim``), mirroring
    :func:`_extract_tenant_id`'s malformed arm.

    The kind/claim *pairing* — a ``principal_kind=runner`` token that
    carries no ``runner_id`` — is enforced fail-closed in
    :func:`_operator_from_claims`, not here, because that check needs the
    already-extracted principal kind. Keeping this extractor kind-agnostic
    mirrors the other optional-claim extractors (``capabilities`` /
    ``platform_admin``) that also do not couple to ``principal_kind``.

    The claim name is configurable via ``JWT_RUNNER_ID_CLAIM_NAME``
    (default ``runner_id``) so realms that surface the id under a
    different attribute are accommodated without a code change.
    """
    claim_name = settings.jwt_runner_id_claim_name
    raw = claims.get(claim_name)
    if raw is None:
        return None
    try:
        return UUID(raw) if isinstance(raw, str) else UUID(str(raw))
    except (ValueError, TypeError, AttributeError) as exc:
        log = structlog.get_logger(__name__)
        log.warning(
            "malformed_runner_id_claim",
            claim_name=claim_name,
            value=raw,
        )
        raise _http_401("malformed_runner_id_claim") from exc


def _extract_sign_in_claims(claims: Any) -> tuple[int | None, str | None, str | None]:
    """Read ``auth_time``, ``acr`` and ``sid``: when and how the person signed in.

    The fresh sign-in check (#4711) and the approve check (#3979) need
    them. A value of the wrong type reads as missing, so the check refuses
    (fail closed). ``auth_time`` must be a whole number (OIDC Core §2 says
    NumericDate; Keycloak sends an integer). A bool is not a time, even
    though Python counts it as an ``int``.
    """
    raw_time = claims.get("auth_time")
    auth_time = raw_time if isinstance(raw_time, int) and not isinstance(raw_time, bool) else None
    acr = claims.get("acr")
    sid = claims.get("sid")
    return (
        auth_time,
        acr if isinstance(acr, str) and acr else None,
        sid if isinstance(sid, str) and sid else None,
    )


def _extract_exp(claims: Any) -> int | None:
    """Read the ``exp`` claim as whole seconds; ``None`` when it is not a number.

    The decode step already requires ``exp`` and checks it. A bool is not
    a time, even though Python counts it as an ``int``.
    """
    raw = claims.get("exp")
    if isinstance(raw, bool) or not isinstance(raw, int | float):
        return None
    return int(raw)


def _extract_azp(claims: Any) -> str | None:
    """Read the ``azp`` claim: the client the token was made for (#5515).

    The approve check compares it with the approval client. A value that
    is not a non-empty string reads as missing, so the check refuses.
    """
    azp = claims.get("azp")
    return azp if isinstance(azp, str) and azp else None


#: Longest address the ``email`` claim may hold (RFC 3696 errata 1690).
_MAX_EMAIL_LENGTH: int = 320


def _email_problem(email: str) -> str | None:
    """Return why *email* is not usable as an address, or ``None`` if it is.

    Checks only the shape: an ``@`` with text on both sides, no
    whitespace or control characters, and not too long. Reserved domains
    such as ``.local`` or ``.test`` pass on purpose (#5561): the address
    is never mailed, so whether it is deliverable does not matter.
    """
    if len(email) > _MAX_EMAIL_LENGTH:
        return "too_long"
    if any(ch.isspace() or not ch.isprintable() for ch in email):
        return "whitespace_or_control"
    local, at, domain = email.rpartition("@")
    if not at:
        return "no_at_sign"
    if not local or not domain:
        return "empty_part"
    return None


def _extract_email(claims: Any, sub: str) -> str | None:
    """Read the ``email`` claim: soft identity for audit rows and the UI.

    An absent claim gives ``None``. A malformed value is dropped (``None``)
    with an ``email_claim_dropped`` warning naming the reason, and the token
    stays valid (#5561): a directory's email format must not decide who can
    use MEHO. The address itself is not logged.
    """
    email = claims.get("email")
    if email is None:
        return None
    if isinstance(email, str):
        reason = _email_problem(email)
        if reason is None:
            return email
    else:
        reason = "non_string"
    log = structlog.get_logger(__name__)
    log.warning("email_claim_dropped", claim_name="email", reason=reason, sub=sub)
    return None


def _start_tenant(
    claims: Any, settings: Settings, tenants: tuple[TenantMembership, ...]
) -> tuple[UUID, TenantRole, bool]:
    """Return the tenant, role and ``approver`` flag the Operator starts with.

    A token with a tenant list (#5239): one role group per tenant, and the
    first entry is the start value; the flat claims are not used.
    :func:`~meho_backplane.auth.current_tenant.select_current_tenant` then
    picks the tenant the request names. A token without a list: today's
    one-group check and the flat ``tenant_id`` and ``tenant_role`` claims.
    MEHO does not read the ``approver`` claim in any token form: it gives
    no right, so the flag is off.
    """
    if tenants:
        reject_duplicate_tenants(tenants)
        grant = group_grant(tenants[0].group)
        return tenants[0].tenant_id, grant.role, grant.approver
    _reject_multiple_role_groups(claims, settings)
    return (
        _extract_tenant_id(claims, settings),
        _extract_tenant_role(claims, settings),
        False,
    )


def _cap_agent_role(principal_kind: PrincipalKind, tenant_role: TenantRole) -> TenantRole:
    """Return the role an agent login acts with: at most ``operator``.

    An agent acts with operator rights in its tenant. Tenant-admin work
    (connectors, targets, conventions, grants, tenant policies) is for
    people. MEHO registers new agents with ``tenant_role=operator``. An
    agent registered earlier still has ``tenant_admin`` in its token, so
    MEHO reads that value as ``operator`` here, and marks the Operator
    (:attr:`~meho_backplane.auth.operator.Operator.agent_role_capped`), so
    MEHO does not send that token to Vault. People, service logins and
    runners keep the role their token carries.
    """
    if principal_kind is PrincipalKind.AGENT and tenant_role is TenantRole.TENANT_ADMIN:
        return TenantRole.OPERATOR
    return tenant_role


def _extract_sub(claims: Any) -> str:
    """Return the ``sub`` claim, or raise 401 ``missing_sub``.

    ``sub`` is mandated by OIDC core §2 / RFC 9068 §2.2.1. The primary
    enforcement point is the ``sub: essential: True`` entry in
    :func:`_decode_with_jwks`'s ``claims_options`` — a token without
    ``sub`` raises ``MissingClaimError('sub')`` during decode, which
    :func:`_classify_decode_error` surfaces as the ``missing_sub`` code.
    This defensive check covers the one residual edge case authlib
    doesn't catch: a ``sub`` that is *present but not a non-empty string*
    (e.g. ``{"sub": null}`` or ``{"sub": ""}`` — neither violates
    "essential" in authlib 1.7's ``_validate_essential_claims`` quite the
    way intuition suggests; ``null`` passes the ``k in self`` check).
    Surface the same ``missing_sub`` code so on-call telemetry sees one
    event class regardless of which mode fired.
    """
    sub = claims.get("sub")
    if not isinstance(sub, str) or not sub:
        log = structlog.get_logger(__name__)
        log.warning("missing_sub", claim_name="sub", reason="empty_or_non_string")
        raise _http_401("missing_sub")
    return sub


def _operator_from_claims(claims: Any, raw_jwt: str, settings: Settings) -> Operator:
    """Project the validated claims into the public :class:`Operator` shape.

    A signature-valid JWT can still carry malformed claim values — most
    notably a tenant claim shape that the issuer hasn't been configured
    to populate. A malformed ``email`` is not one of them: it is dropped
    with a warning and the token stays valid (#5561). The security
    contract is that *every* failure to materialise a trusted operator
    from a token surfaces as 401 — never an unhandled 500 — but the failure *reason* must be
    distinguishable in logs so on-call doesn't have to guess between a
    misconfigured issuer, a tampered token, and a legitimate
    ``tenant_role`` the v0.2 enum doesn't yet model.

    Tenant-claim extraction runs *before* the :class:`Operator`
    constructor: each failure mode has its own structlog event and 401
    detail token (``missing_tenant_claim`` / ``malformed_tenant_claim``
    / ``missing_tenant_role_claim`` / ``unknown_tenant_role``) so the
    bare ``invalid_token`` fallback is reserved for unexpected
    pydantic validation failures, logged as ``operator_validation_failed``
    with the failing fields.
    The one-group check (``multiple_role_groups``, #4594) runs before
    them: a person in two login groups carries a ``tenant_role`` Keycloak
    picked at random, so the tenant extractors would accept it.

    A token with a ``meho_tenants`` list (#5239) skips the flat
    ``tenant_id`` / ``tenant_role`` / ``approver`` claims and the
    ``groups`` check. The rule becomes one role group per tenant
    (:func:`~meho_backplane.auth.current_tenant.reject_duplicate_tenants`),
    and the Operator starts in the first entry's tenant. The caller
    (:func:`verify_jwt_for_audience`) then picks the current tenant.

    ``principal_kind`` extraction is graceful only for the **absent**
    claim (→ ``user`` default, the pre-G11.2 legacy contract); a
    present-but-unrecognised value fails closed with its own 401 detail
    token (``unknown_principal_kind``), matching the tenant-claim
    extractors above.
    """
    sub = _extract_sub(claims)
    name = claims.get("name")
    email = _extract_email(claims, sub)
    principal_kind = _extract_principal_kind(claims, settings)
    tenants = _extract_tenants(claims, settings, principal_kind)
    tenant_id, token_role, approver = _start_tenant(claims, settings, tenants)
    tenant_role = _cap_agent_role(principal_kind, token_role)
    client_id = _extract_client_id(claims, settings, principal_kind)
    capabilities = _extract_capabilities(claims, settings)
    scopes = _extract_scopes(claims, settings)
    # The platform admin fact counts for a person only: an agent, a service
    # and a runner login keep the rights of their own role in their own
    # tenant, whatever their token says (the test of ``is_human_principal``).
    platform_admin = (
        _extract_platform_admin(claims, settings) and principal_kind not in MACHINE_PRINCIPAL_KINDS
    )
    runner_id = _extract_runner_id(claims, settings)
    tenants_claim_malformed = _tenants_claim_malformed(claims, settings)
    self_approver = _extract_self_approver(claims, settings, principal_kind, tenant_id, tenants)
    auth_time, acr, sid = _extract_sign_in_claims(claims)
    if principal_kind is PrincipalKind.RUNNER and runner_id is None:
        # Fail-closed pairing (Initiative #2415, #2502): a runner-kind
        # token with no ``runner_id`` cannot be scoped by the gateway
        # guard, so it must never materialise. A mis-provisioned runner
        # client that carries ``principal_kind=runner`` but lost its
        # ``runner_id`` mapper is rejected here rather than roaming the
        # gateway with an unbindable identity.
        log = structlog.get_logger(__name__)
        log.warning("missing_runner_id_claim", claim_name=settings.jwt_runner_id_claim_name)
        raise _http_401("missing_runner_id_claim")
    try:
        return Operator(
            sub=sub,
            name=name if isinstance(name, str) else None,
            email=email,
            raw_jwt=raw_jwt,
            tenant_id=tenant_id,
            tenant_role=tenant_role,
            principal_kind=principal_kind,
            client_id=client_id,
            capabilities=capabilities,
            scopes=scopes,
            platform_admin=platform_admin,
            approver=approver,
            kb_import_only=_extract_kb_import_only(claims),
            kb_export_only=_extract_kb_export_only(claims),
            conventions_drift_only=_extract_conventions_drift_only(claims),
            runner_id=runner_id,
            tenants=tenants,
            self_approver=self_approver,
            old_group=_old_group(claims, settings, principal_kind, tenants),
            tenants_claim_malformed=tenants_claim_malformed,
            auth_time=auth_time,
            token_exp=_extract_exp(claims),
            acr=acr,
            sid=sid,
            azp=_extract_azp(claims),
            agent_role_capped=tenant_role is not token_role,
            mcp_profile_claim=read_mcp_profile_claim(claims),  # 403 when bad (#6099)
        )
    except pydantic.ValidationError as exc:
        # Field names only: the input values may hold personal data.
        log = structlog.get_logger(__name__)
        log.warning(
            "operator_validation_failed",
            fields=sorted({".".join(str(part) for part in err["loc"]) for err in exc.errors()}),
            sub=sub,
        )
        raise _http_401("invalid_token") from exc


async def refuse_blocked_principal(operator: Operator, *, check_tenant: bool = True) -> None:
    """Raise 403 ``principal_blocked`` when an admin blocked this login.

    The login counts as blocked when its ``sub`` is on the list, or, for a
    login that is not a person, the agent name of its token (``agent:<name>``,
    the token's client id); see
    :func:`~meho_backplane.auth.principal_block.is_operator_blocked`.
    A block in every tenant always counts. A block in one tenant counts
    only when the login works in that tenant: the tenant is chosen
    (``tenant_chosen``) and *check_tenant* is set. So a person with
    several tenants can still sign in and pick a tenant where no block
    holds; the pick itself checks the tenant it moves to.

    Raises 503 ``principal_block_check_unavailable`` when the block list
    cannot be read: an unknown state never lets the request through.
    """
    from meho_backplane.auth.principal_block import (
        PRINCIPAL_BLOCKED_MESSAGE,
        PrincipalBlockUnavailableError,
        is_operator_blocked,
    )

    try:
        tenant_id = operator.tenant_id if check_tenant and operator.tenant_chosen else None
        blocked = await is_operator_blocked(operator, tenant_id)
    except PrincipalBlockUnavailableError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="principal_block_check_unavailable",
        ) from exc
    if blocked:
        structlog.get_logger(__name__).info("principal_blocked_refused", sub=operator.sub)
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"principal_blocked: {PRINCIPAL_BLOCKED_MESSAGE}",
        )


async def verify_jwt_for_audience(
    authorization: str | None,
    *,
    expected_audience: str,
    requested_tenant: str | None = None,
    allow_unchosen: bool = False,
    allow_mcp_profile: bool = False,
    check_tenant_block: bool = True,
    platform_admin_own_way_back: bool = False,
) -> Operator:
    """Validate a Bearer token against an explicit ``aud`` claim value.

    The full JWT-validation chain (Bearer extraction → JWKS fetch +
    kid-rotation retry → signature/claims/structure validation →
    Operator projection) parametrised by audience. This is the public
    seam the chassis :func:`verify_jwt` dependency uses with
    ``settings.keycloak_audience``; MCP routes (G0.5-T2) use the same
    seam with the MCP canonical URI per RFC 8707 §2 / RFC 9728 §7.4
    audience-binding semantics. Keeping both surfaces on a single chain
    avoids drift between "what the chassis validates" and "what MCP
    validates" — issuer / kid-rotation / signature handling stays
    identical; only the audience differs.

    Raises 401 on every failure mode the chassis chain raises. Each
    decode-stage failure surfaces a *specific* ``detail`` code so an
    operator chasing the 401 can name the failed check (see
    :func:`_classify_decode_error` for the full mapping):
    ``invalid_audience`` / ``invalid_issuer`` / ``missing_sub`` /
    ``missing_exp`` / ``token_expired`` /
    ``signature_verification_failed`` /
    ``token_not_yet_valid`` / ``malformed_jws``, with the residual
    ``invalid_token`` kept only for the small set of structural
    failures that aren't authlib :class:`DecodeError` (``alg: none``
    rejection, future :class:`JoseError` subclasses, post-refresh kid
    miss).
    The expected-vs-received diagnostic values land in the structlog
    event only — never in the unauthenticated 401 body — mirroring the
    existing ``malformed_tenant_claim`` precedent (G0.9.1-T12).

    Defence in depth: an empty or whitespace-only ``expected_audience``
    short-circuits to a 401 whose ``detail`` is
    :data:`AUDIENCE_NOT_CONFIGURED_REMEDIATION` — it still starts with
    the ``audience_not_configured`` token (callers that match the prefix
    keep working) but now also names ``MCP_RESOURCE_URI`` /
    ``BACKPLANE_URL`` + the Keycloak audience-mapper step and links the
    operator runbook, so the failure is actionable rather than opaque
    (#633). The MCP route derives the audience from ``MCP_RESOURCE_URI``
    / ``BACKPLANE_URL`` and returns an empty string when neither is set;
    without this guard the fail-closed property would rely on the
    *issuer* never emitting a token with an empty ``aud`` claim — a true
    assumption against any real Keycloak deployment but one external
    invariant away from a bypass. Failing the check locally to the
    verifier makes the property auditable in one place.

    Current tenant (#5239): *requested_tenant* is the value of the
    ``Meho-Tenant`` header (or the web session's tenant). The last step,
    :func:`~meho_backplane.auth.current_tenant.select_current_tenant`,
    picks the tenant the request works in and may raise 400
    ``tenant_not_chosen`` or 403 ``tenant_not_member`` /
    ``tenant_not_found``. *allow_unchosen* is for the status answers only.

    Block list: after the tenant is chosen, a login that an admin blocked
    (everywhere or in that tenant) gets 403 ``principal_blocked``
    (:mod:`meho_backplane.auth.principal_block`). Without a chosen tenant,
    only a block in every tenant counts. *check_tenant_block* off does the
    same for a chosen tenant: only the console's tenant picker and switch
    set it, because they do not work in the session's tenant.

    Way back: *platform_admin_own_way_back* is for the unblock route only.
    A login whose own token says platform admin is then not refused for a
    block in the current tenant, so that person can remove it. A block in
    every tenant always counts.

    Profile tokens (#6099): a token with the ``mcp_profile`` claim gets 403
    ``mcp_profile_scope_violation`` unless *allow_mcp_profile* is set. Only
    the MCP route sets it. So a new entrance refuses such a token unless it
    allows it on purpose (:mod:`meho_backplane.auth.mcp_profile_claim`).
    """
    if not expected_audience or not expected_audience.strip():
        raise _http_401(AUDIENCE_NOT_CONFIGURED_REMEDIATION)
    token = _extract_bearer_token(authorization)
    settings = get_settings()
    claims = await _decode_with_kid_rotation(
        token,
        settings,
        expected_audience=expected_audience,
    )
    operator = _operator_from_claims(claims, token, settings)
    if not allow_mcp_profile:
        refuse_profile_token(operator)
    operator = await select_current_tenant(
        operator, requested_tenant, allow_unchosen=allow_unchosen
    )
    way_back = platform_admin_own_way_back and operator.platform_admin
    await refuse_blocked_principal(operator, check_tenant=check_tenant_block and not way_back)
    return operator


def header_value(value: object) -> str | None:
    """Return *value* when it is a header string, else ``None``.

    A dependency called as a plain function (not through FastAPI) gets
    the ``Header(...)`` default object instead of a string.
    """
    return value if isinstance(value, str) else None


def mark_token_checked(operator: Operator) -> Operator:
    """*operator* with :attr:`~Operator.token_checked` set.

    Only the four token checks of a REST or MCP call use it:
    :func:`verify_jwt`, :func:`verify_jwt_allow_unchosen`,
    :func:`verify_jwt_platform_admin_way_back` and
    :func:`~meho_backplane.mcp.auth.verify_mcp_jwt`. The shared step
    :func:`verify_jwt_for_audience` does not: it also serves the web
    console session and the scheduled agent run.
    """
    return operator.model_copy(update={"token_checked": True})


async def verify_jwt_allow_unchosen(
    authorization: str | None = Header(default=None),
    meho_tenant: str | None = Header(default=None, alias=TENANT_HEADER, include_in_schema=False),
) -> Operator:
    """Like :func:`verify_jwt`, but a login with several tenants needs no header.

    Only for the status answer behind ``meho status`` (#5239). The
    result may have ``tenant_chosen=False``; the caller must then answer
    with the person's tenants and do no tenant work.
    """
    settings = get_settings()
    operator = await verify_jwt_for_audience(
        authorization,
        expected_audience=settings.keycloak_audience,
        requested_tenant=header_value(meho_tenant),
        allow_unchosen=True,
    )
    return mark_token_checked(operator)


async def verify_jwt(
    authorization: str | None = Header(default=None),
    meho_tenant: str | None = Header(default=None, alias=TENANT_HEADER, include_in_schema=False),
) -> Operator:
    """FastAPI dependency: validate the Bearer token and return an Operator.

    Raises 401 on every failure mode — missing header, malformed
    ``Authorization`` shape, JWKS unreachable, signature mismatch,
    expired token, audience mismatch, issuer mismatch, malformed JWT.
    Each decode-stage failure surfaces a *specific* ``detail`` code
    (``invalid_audience`` / ``invalid_issuer`` / ``missing_sub`` /
    ``token_expired`` / ``signature_verification_failed`` /
    ``token_not_yet_valid`` / ``malformed_jws``) so an operator
    chasing the 401 can name the failed check; the expected-vs-received
    diagnostic values land in the structlog event only — never in the
    response body. The error body is intentionally terse
    (``{"detail": "<reason>"}``) and never echoes claim values; that
    prevents an unauthenticated caller from probing the backplane for
    token shape.

    Kid-rotation handling lives in :func:`_decode_with_kid_rotation`:
    on the canonical "Key not found" ValueError from authlib, the JWKS
    cache is refreshed exactly once and the verify is retried. A
    second miss is a hard 401 ``invalid_token``.

    The ``Meho-Tenant`` header names the current tenant (#5239); see
    :mod:`meho_backplane.auth.current_tenant` for the rules.
    """
    settings = get_settings()
    operator = await verify_jwt_for_audience(
        authorization,
        expected_audience=settings.keycloak_audience,
        requested_tenant=header_value(meho_tenant),
    )
    return mark_token_checked(operator)


async def verify_jwt_platform_admin_way_back(
    authorization: str | None = Header(default=None),
    meho_tenant: str | None = Header(default=None, alias=TENANT_HEADER, include_in_schema=False),
) -> Operator:
    """Like :func:`verify_jwt`, but a platform admin may pass a tenant block.

    Only for the unblock route. A platform admin who an admin blocked in
    the current tenant gets through the token check, so the route can
    let that person remove their own block. A block in every tenant still
    refuses the request.
    """
    settings = get_settings()
    operator = await verify_jwt_for_audience(
        authorization,
        expected_audience=settings.keycloak_audience,
        requested_tenant=header_value(meho_tenant),
        platform_admin_own_way_back=True,
    )
    return mark_token_checked(operator)


async def keycloak_readiness_probe() -> ProbeResult:
    """Readiness probe: confirm Keycloak's JWKS endpoint is fetchable.

    Registered with :mod:`meho_backplane.health` at app startup.

    The probe issues a fresh discovery + JWKS fetch on every call. That
    is intentional: ``/ready`` should reflect *current* dependency
    health, not a stale cache state. Probes are cheap by registry
    contract (Task #19), and Keycloak's JWKS endpoint is a single
    HTTP GET against a CDN-able JSON document — a few hundred
    milliseconds in the worst case.

    Async because the JWKS fetch goes through :func:`_http_get_json`'s
    :class:`httpx.AsyncClient`. The previous sync twin
    (``_http_get_json_sync``) blocked the FastAPI event loop on every
    ``/ready`` poll — on a busy worker that's enough to starve request
    handling while the discovery + JWKS round-trips complete. Sharing
    the async client path with the request hot path also keeps a
    single transport configured the same way (timeouts, retries when
    they land in v0.2).

    Failure detail surfaces the exception class name (not its
    message) so the probe payload never leaks issuer URLs or other
    operator-controllable strings into a 503 response.
    """
    try:
        settings = get_settings()
    except Exception as exc:
        return ProbeResult(
            name="keycloak",
            ok=False,
            detail=f"settings_unavailable: {type(exc).__name__}",
        )

    discovery_url = f"{settings.keycloak_discovery_base}/.well-known/openid-configuration"

    try:
        discovery = await _http_get_json(discovery_url)
        jwks_uri = discovery.get("jwks_uri")
        if not isinstance(jwks_uri, str) or not jwks_uri:
            return ProbeResult(
                name="keycloak",
                ok=False,
                detail="jwks_uri_missing",
            )
        jwks = await _http_get_json(jwks_uri)
        if not isinstance(jwks.get("keys"), list):
            return ProbeResult(
                name="keycloak",
                ok=False,
                detail="jwks_malformed",
            )
    except Exception as exc:
        return ProbeResult(
            name="keycloak",
            ok=False,
            detail=f"jwks_fetch_failed: {type(exc).__name__}",
        )

    return ProbeResult(name="keycloak", ok=True, detail="jwks_fetched")
