# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The ID token of a passkey touch for a console approve (#6215).

The console sends a person to Keycloak for a passkey touch with
``acr_values=meho-touch`` and a ``nonce`` that is the binding hash of the
touch challenge. Keycloak answers with an authorization code. This module
swaps the code for the ID token and checks it:

* :func:`fetch_touch_id_token` exchanges the code with the console client
  and gives back only the ID token. The access token and the refresh token
  of the answer are dropped at once: a touch never makes or renews a
  console session, and nothing of the answer is stored.
* :func:`read_touch_id_token` checks the signature against the realm keys,
  the issuer, the audience (the console client) and the end time.
* :func:`check_touch_claims` checks what the token says about the touch:
  the person, the ``nonce``, the time, the level and the method.

An answer of Keycloak that cannot be read is a failure with a reason,
like every other one: ``token_not_readable``. That is an answer that is
not a JSON object (for example an HTML page with status ``200``), and a
JSON object with a field of the wrong type (:class:`_TokenAnswer` is the
one shape MEHO accepts).

Every failure has its own reason, a short machine-readable word. No token
is ever logged.
"""

from __future__ import annotations

import hmac
import warnings
from collections.abc import Mapping
from datetime import datetime
from typing import Any, Final

import httpx
import httpx2
from authlib.integrations.base_client.errors import MismatchingStateError, OAuthError
from authlib.jose import JsonWebKey, JsonWebToken
from pydantic import BaseModel, ConfigDict

from meho_backplane.auth.approval_sign_in import TOUCH_AMR, TOUCH_LEVEL_ACR
from meho_backplane.auth.jwt import (
    _ACCEPTED_ALGORITHMS,
    _AUTHLIB_DECODE_ERRORS,
    _accepted_issuers,
    _fetch_jwks,
    _reserve_forced_refresh,
)
from meho_backplane.settings import Settings, get_settings
from meho_backplane.ui.auth.flow import (
    OAuthFlowError,
    _ensure_client_configured,
    _post_to_token_endpoint,
    resolve_oidc_endpoints,
)
from meho_backplane.ui.auth.verifier_store import PendingFlow

__all__ = [
    "TOUCH_CLOCK_LEEWAY_SECONDS",
    "TOUCH_OK",
    "TouchTokenError",
    "check_touch_claims",
    "fetch_touch_id_token",
    "read_touch_id_token",
]

#: The result of a touch that passed every check.
TOUCH_OK: Final[str] = "ok"

#: How many seconds the clock of Keycloak may run behind the clock of MEHO
#: before a touch counts as older than its challenge (#6216).
TOUCH_CLOCK_LEEWAY_SECONDS: Final[int] = 1


class TouchTokenError(Exception):
    """The ID token of a touch could not be fetched or checked.

    ``reason`` is the machine-readable cause:

    * ``code_exchange_failed``: Keycloak did not swap the code for tokens.
    * ``keycloak_unreachable``: the token request did not reach Keycloak.
    * ``token_not_readable``: the answer to the token request is not a
      token answer, for example an HTML page or a field of the wrong type.
    * ``id_token_missing``: the answer had no ID token.
    * ``keys_unavailable``: the realm keys could not be loaded or read.
    * ``id_token_invalid``: the signature, the issuer, the audience or the
      end time of the ID token is wrong.
    """

    def __init__(self, reason: str) -> None:
        self.reason = reason
        super().__init__(reason)


class _TokenAnswer(BaseModel):
    """The one shape of a token answer that MEHO reads for a touch.

    Each field is optional, but a field that is there has its own type
    (RFC 6749 section 5.1, OIDC Core 1.0 section 3.1.3.3). Other fields
    are allowed and not read.
    """

    model_config = ConfigDict(strict=True, extra="allow", frozen=True)

    id_token: str | None = None
    access_token: str | None = None
    refresh_token: str | None = None
    token_type: str | None = None
    scope: str | None = None
    expires_in: int | None = None
    expires_at: int | None = None
    refresh_expires_in: int | None = None


async def fetch_touch_id_token(
    *, pending: PendingFlow, state: str, authorization_response: str, redirect_uri: str
) -> str:
    """Swap the code of a touch for tokens and return the ID token only.

    *pending* is the flow the callback took from the store. The other
    tokens of the answer are not kept.
    """
    settings = get_settings()
    try:
        _ensure_client_configured(settings)
        endpoints = await resolve_oidc_endpoints()
        token = await _post_to_token_endpoint(
            settings,
            endpoints,
            redirect_uri=redirect_uri,
            authorization_response=authorization_response,
            state=state,
            pending=pending,
        )
        answer = _TokenAnswer.model_validate(token)
    except (OAuthFlowError, MismatchingStateError, OAuthError) as exc:
        raise TouchTokenError("code_exchange_failed") from exc
    except (httpx.HTTPError, httpx2.HTTPError) as exc:
        raise TouchTokenError("keycloak_unreachable") from exc
    except (ValueError, TypeError, ArithmeticError) as exc:
        # The answer is not JSON, not a JSON object, or a field has the
        # wrong type. The token client of Authlib raises ``TypeError`` or
        # ``OverflowError`` for some of them, and the shape check raises a
        # ``ValueError``.
        raise TouchTokenError("token_not_readable") from exc
    if not answer.id_token:
        raise TouchTokenError("id_token_missing")
    return answer.id_token


def _decode(id_token: str, jwks: dict[str, Any], settings: Settings) -> dict[str, Any]:
    """Check *id_token* against *jwks* and return its claims.

    The audience of an ID token is the client that asked for it (OIDC Core
    1.0 section 2): the console client.
    """
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        claims = JsonWebToken(list(_ACCEPTED_ALGORITHMS)).decode(
            id_token,
            JsonWebKey.import_key_set(jwks),
            claims_options={
                "iss": {"essential": True, "values": _accepted_issuers(settings)},
                "aud": {"essential": True, "value": settings.ui_keycloak_client_id},
                "sub": {"essential": True},
                "exp": {"essential": True},
            },
        )
        claims.validate(leeway=settings.keycloak_jwt_leeway_seconds)
        return dict(claims)


async def _realm_keys(*, force_refresh: bool = False) -> dict[str, Any]:
    """The realm keys; ``keys_unavailable`` when they cannot be loaded or read."""
    try:
        return await _fetch_jwks(force_refresh=force_refresh)
    except (httpx.HTTPError, KeyError, ValueError) as exc:
        raise TouchTokenError("keys_unavailable") from exc


async def read_touch_id_token(id_token: str) -> dict[str, Any]:
    """Check the signature and the standard claims of *id_token*; return its claims.

    A token signed with a key the cached key set does not have gets one
    new read of the realm keys, within the limit that guards every such
    read.
    """
    settings = get_settings()
    jwks = await _realm_keys()
    try:
        return _decode(id_token, jwks, settings)
    except ValueError:
        # The key id is not in the cached key set: the realm may have new keys.
        pass
    except _AUTHLIB_DECODE_ERRORS as exc:
        raise TouchTokenError("id_token_invalid") from exc
    if not await _reserve_forced_refresh():
        raise TouchTokenError("id_token_invalid")
    jwks = await _realm_keys(force_refresh=True)
    try:
        return _decode(id_token, jwks, settings)
    except ValueError as exc:
        raise TouchTokenError("id_token_invalid") from exc
    except _AUTHLIB_DECODE_ERRORS as exc:
        raise TouchTokenError("id_token_invalid") from exc


def check_touch_claims(
    claims: Mapping[str, Any],
    *,
    sub: str,
    binding_hash: str,
    challenge_created_at: datetime,
) -> str:
    """What the ID token says about the touch: :data:`TOUCH_OK` or the reason it fails.

    The checks, in this order, each with its own reason:

    1. ``other_person``: ``sub`` is not *sub*, the person of the console
       session.
    2. ``nonce_mismatch``: ``nonce`` is not *binding_hash*, so the touch
       was not made for this approval.
    3. ``auth_time_before_challenge``: ``auth_time`` is missing, or the
       sign-in is from before the challenge was made. The token carries
       the time in whole seconds, so whole seconds are compared. The
       clock of Keycloak may run :data:`TOUCH_CLOCK_LEEWAY_SECONDS` behind
       the clock of MEHO; a sign-in earlier than that is not a touch.
    4. ``acr_not_touch_level``: ``acr`` is not the passkey touch level.
    5. ``amr_without_passkey``: ``amr`` does not name the passkey step.

    The level, the ``nonce`` and the time decide. ``amr`` alone never
    does: it can still name the passkey on a normal login shortly after a
    touch.
    """
    if claims.get("sub") != sub:
        return "other_person"
    nonce = claims.get("nonce")
    if not isinstance(nonce, str) or not hmac.compare_digest(nonce.encode(), binding_hash.encode()):
        return "nonce_mismatch"
    auth_time = claims.get("auth_time")
    if (
        not isinstance(auth_time, int)
        or isinstance(auth_time, bool)
        or auth_time < int(challenge_created_at.timestamp()) - TOUCH_CLOCK_LEEWAY_SECONDS
    ):
        return "auth_time_before_challenge"
    if claims.get("acr") != TOUCH_LEVEL_ACR:
        return "acr_not_touch_level"
    amr = claims.get("amr")
    if not isinstance(amr, list) or TOUCH_AMR not in amr:
        return "amr_without_passkey"
    return TOUCH_OK
