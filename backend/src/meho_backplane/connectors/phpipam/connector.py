# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""PhpipamConnector -- the typed connector for phpIPAM 1.x (IP address management).

One target is one phpIPAM API app. The connector reads subnets and free
addresses, and reserves or releases one address. The operation bodies live
in :mod:`.reads` and :mod:`.writes`; this module holds the login, the one
helper every vendor call goes through (:meth:`PhpipamConnector.api_call`),
the fingerprint, the probe and the thin handler methods the dispatcher binds.

Login
-----

The secret (see :mod:`.session`) is either the app code of the API app or a
phpIPAM user. With an app code, MEHO sends it as the ``phpipam-token`` header.
With a user, MEHO logs in once with ``POST /api/{app_id}/user/`` (HTTP Basic),
keeps the token it gets, and sends that. When phpIPAM refuses the token later
(401 or 403; a user token runs out after some hours), MEHO logs in again once
and sends the call again. phpIPAM checks the token before it runs a call, so
a refused call changed nothing and sending it again is safe. A second refusal
becomes ``connector_auth_failed``.

A failed login (phpIPAM refuses the user, or answers any other error, for
example HTTP 500 for a wrong password) forgets the cached secret of the
target, so the next call reads the secret again: a corrected secret works
without a restart.

The login call is sent without a trace, so the token in its answer is never
recorded. :meth:`PhpipamConnector.trace_response_body` also masks every
``token`` or ``password`` field in the answers that are recorded.
"""

from __future__ import annotations

import asyncio
from contextlib import nullcontext
from datetime import UTC, datetime
from typing import Any, Final

import httpx
import structlog

from meho_backplane.auth.operator import Operator
from meho_backplane.connectors._shared.cache_key import target_cache_key
from meho_backplane.connectors._shared.fingerprint import unreachable_fingerprint
from meho_backplane.connectors._shared.login_mark import login_request
from meho_backplane.connectors._shared.secret_readers import SecretReaders
from meho_backplane.connectors._shared.system_operator import is_system_operator
from meho_backplane.connectors._shared.vcf_auth import (
    basic_auth_header,
    is_acceptable_auth_model,
)
from meho_backplane.connectors.adapters.http import HttpConnector, change_sent_once_before
from meho_backplane.connectors.phpipam._errors import (
    AUTH_REMEDIATION,
    PhpipamApiError,
    auth_error,
    body_message,
    phpipam_message,
)
from meho_backplane.connectors.phpipam._paths import _USER_PATH, api_path
from meho_backplane.connectors.phpipam.session import (
    PhpipamCredentials,
    PhpipamCredentialsLoader,
    PhpipamTargetLike,
    load_credentials_from_vault,
    resolve_target_config,
)
from meho_backplane.connectors.schemas import (
    AuthModel,
    FingerprintResult,
    OperationResult,
    ProbeResult,
)
from meho_backplane.connectors.target_form import CredentialField, CredentialWay, TargetField

__all__ = ["PhpipamConnector"]

_log = structlog.get_logger(__name__)

#: The header phpIPAM reads the token from (``token`` works too).
TOKEN_HEADER: Final[str] = "phpipam-token"

#: Field names whose values never reach a stored trace.
_SECRET_FIELDS: Final[frozenset[str]] = frozenset({"token", "password", "app_code"})
_MASK: Final[str] = "<redacted>"

_PROBE_METHOD: Final[str] = "GET /api/{app_id}/user/ (no token)"

_CacheKey = tuple[str, ...]


def _may_use_cache(operator: Operator) -> bool:
    """Only a call with a person's token may use a cached secret or token."""
    return bool(operator.raw_jwt) and not is_system_operator(operator)


def _mask_secrets(value: Any) -> Any:
    """Return *value* with every ``token`` / ``password`` field masked."""
    if isinstance(value, dict):
        return {
            key: (_MASK if str(key).lower() in _SECRET_FIELDS else _mask_secrets(item))
            for key, item in value.items()
        }
    if isinstance(value, list):
        return [_mask_secrets(item) for item in value]
    return value


class PhpipamConnector(HttpConnector):
    """phpIPAM 1.x REST connector.

    Registered as ``("phpipam", "1.x", "phpipam-rest")``, so the connector ID
    is ``phpipam-rest-1.x``, plus the wildcard row ``("phpipam", "", "")``.
    phpIPAM's API reports no product version, so ``supported_version_range``
    stays ``None`` and ``version_range_reason`` says why.
    """

    product = "phpipam"
    version = "1.x"
    impl_id = "phpipam-rest"
    summary = "Lists phpIPAM subnets and free addresses, and reserves or releases an IP address."
    supported_version_range: str | None = None
    version_range_reason = (
        "The phpIPAM API reports no version. The connector is built from the 1.8.2 API reference."
    )
    priority = 1
    target_fields = (
        TargetField(
            key="app_id",
            label="API app ID",
            help="The ID of the API app in phpIPAM (Administration, API).",
            required=True,
        ),
        TargetField(
            key="base_path",
            label="Base path",
            help="The sub-path phpIPAM runs under, for example /phpipam.",
        ),
        TargetField(
            key="scheme",
            label="Scheme",
            help="How MEHO reaches phpIPAM: https or http.",
            kind="choice",
            choices=("https", "http"),
            default="https",
        ),
    )
    credential_ways = (
        CredentialWay(
            key="app_code",
            label="API app code",
            fields=(
                CredentialField(
                    name="token",
                    label="App code",
                    help="The app code of an API app with the security SSL with App code token.",
                ),
            ),
        ),
        CredentialWay(
            key="user",
            label="phpIPAM user",
            fields=(
                CredentialField(name="username", label="User name", hidden=False),
                CredentialField(name="password", label="Password"),
            ),
        ),
    )
    test_operation = "phpipam.subnet.list"

    def __init__(self, *, credentials_loader: PhpipamCredentialsLoader | None = None) -> None:
        super().__init__()
        self._credentials_loader: PhpipamCredentialsLoader = (
            credentials_loader if credentials_loader is not None else load_credentials_from_vault
        )
        self._credentials: dict[_CacheKey, PhpipamCredentials] = {}
        self._tokens: dict[_CacheKey, str] = {}
        # The callers whose own Vault read of a target's secret passed.
        self._readers = SecretReaders()
        self._locks: dict[_CacheKey, asyncio.Lock] = {}

    # ------------------------------------------------------------------
    # Login and cache
    # ------------------------------------------------------------------

    @staticmethod
    def _key(target: PhpipamTargetLike) -> _CacheKey:
        return (*target_cache_key(target), str(target.secret_ref or ""))

    async def auth_headers(self, target: PhpipamTargetLike, operator: Operator) -> dict[str, str]:
        """Return ``{"phpipam-token": <token>}`` for a call to *target*."""
        auth_model = getattr(target, "auth_model", None)
        if not is_acceptable_auth_model(auth_model):
            raise NotImplementedError(
                f"PhpipamConnector only supports auth_model="
                f"{AuthModel.SHARED_SERVICE_ACCOUNT.value!r}; target {target.name!r} "
                f"asked for auth_model={auth_model!r}"
            )
        key = self._key(target)
        use_cache = _may_use_cache(operator)
        async with self._locks.setdefault(key, asyncio.Lock()):
            credentials = self._credentials.get(key) if use_cache else None
            # A saved secret is used by a caller only after their own Vault
            # read passed once. ``has_read`` is asked only when a saved secret
            # is there, because a yes notes the caller's kept login.
            if credentials is None or not self._readers.has_read(target, operator):
                credentials = await self._credentials_loader(target, operator)
                self._credentials[key] = credentials
                if use_cache:
                    self._readers.record(target, operator)
            if credentials.app_token:
                return {TOKEN_HEADER: credentials.app_token}
            token = self._tokens.get(key) if use_cache else None
            if token is None:
                try:
                    token = await self._login(target, credentials)
                except Exception:
                    # The secret may be wrong: the next call must read it again.
                    self._credentials.pop(key, None)
                    raise
                self._tokens[key] = token
            return {TOKEN_HEADER: token}

    async def _login(self, target: PhpipamTargetLike, credentials: PhpipamCredentials) -> str:
        """Log in as the phpIPAM user and return the token. No trace is recorded."""
        config = resolve_target_config(target)
        path = api_path(config.base_path, _USER_PATH, {"app_id": config.app_id})
        client = await self._http_client(target)
        with login_request():
            response = await client.post(
                path,
                headers={
                    "Authorization": basic_auth_header(
                        credentials.username or "", credentials.password or ""
                    )
                },
                extensions=self._request_extensions(target),
            )
        if response.status_code in (401, 403):
            raise auth_error(response, target=target, stage="login")
        if 300 <= response.status_code < 400:
            # A redirect that MEHO did not follow is never a login, whatever
            # its body holds. Nothing of the body reaches the error.
            raise PhpipamApiError(
                f"phpIPAM user login for target {target.name!r} failed with HTTP "
                f"{response.status_code}",
                http_status=response.status_code,
                upstream_message=None,
                remediation=AUTH_REMEDIATION,
            )
        if response.status_code >= 400:
            # phpIPAM answers HTTP 500 to a wrong user name or password.
            raise PhpipamApiError(
                f"phpIPAM user login for target {target.name!r} failed with HTTP "
                f"{response.status_code}",
                http_status=response.status_code,
                upstream_message=phpipam_message(response),
                remediation=AUTH_REMEDIATION,
            )
        try:
            body: Any = response.json()
        except ValueError:
            body = None
        data = body.get("data") if isinstance(body, dict) else None
        token = data.get("token") if isinstance(data, dict) else None
        if not isinstance(token, str) or not token:
            raise PhpipamApiError(
                f"phpIPAM user login for target {target.name!r} returned no token",
                http_status=response.status_code,
                upstream_message=None,
            )
        _log.info("phpipam_login_done", target=target.name, app_id=config.app_id)
        return token

    def _drop_token(self, target: PhpipamTargetLike) -> None:
        self._tokens.pop(self._key(target), None)

    async def invalidate_credentials(self, target: PhpipamTargetLike) -> None:
        """Forget the target's cached secret and token (after a refused login).

        The next call reads the secret again, so a corrected secret works
        without a restart.
        """
        prefix = target_cache_key(target)
        for cache in (self._credentials, self._tokens):
            for key in [key for key in cache if key[:2] == prefix]:
                del cache[key]
        self._readers.forget(target)

    async def aclose(self) -> None:
        """Forget every cached secret and token, then close the HTTP clients."""
        self._credentials.clear()
        self._tokens.clear()
        self._readers.clear()
        await super().aclose()

    def trace_response_body(self, response: httpx.Response) -> Any:
        """Record phpIPAM answers with every ``token`` / ``password`` field masked."""
        try:
            body = response.json()
        except ValueError:
            return None
        try:
            return _mask_secrets(body)
        except Exception:  # a trace must never break the call, and never leak
            return _MASK

    # ------------------------------------------------------------------
    # The one way to call phpIPAM
    # ------------------------------------------------------------------

    async def api_call(
        self,
        target: PhpipamTargetLike,
        operator: Operator,
        method: str,
        template: str,
        values: dict[str, object] | None = None,
        *,
        json: dict[str, Any] | None = None,
        not_found_ok: bool = False,
    ) -> dict[str, Any] | None:
        """Send one call to phpIPAM and return its answer (``{code, success, data, ...}``).

        ``None`` when phpIPAM answers 404 and *not_found_ok* is set (phpIPAM
        answers 404 for "no addresses", "no subnets" and "address not
        reserved"). A 401 or 403 with a user token logs in again and sends the
        call once more, unless a change already followed a redirect: a
        change is sent at most twice. A redirect after a change that MEHO did
        not follow raises :class:`httpx.HTTPStatusError` unchanged, for the
        dispatcher. Every other error answer raises
        :class:`~meho_backplane.connectors.phpipam._errors.PhpipamApiError`.
        A lost answer (time-out, broken connection) raises
        :class:`httpx.TransportError` unchanged: a write is never sent twice.
        """
        config = resolve_target_config(target)
        path = api_path(config.base_path, template, {"app_id": config.app_id, **(values or {})})
        is_change = method != "GET"
        for attempt in (1, 2):
            try:
                if not is_change:
                    body = await self._get_json(target, path, operator=operator)
                else:
                    # A change is sent at most twice: its repeat after a new
                    # login follows no redirect.
                    repeat = change_sent_once_before() if attempt == 2 else nullcontext()
                    with repeat:
                        body = await self._post_json(
                            target,
                            path,
                            operator=operator,
                            verb=method,
                            json=json,
                        )
            except httpx.HTTPStatusError as exc:
                response = exc.response
                status = response.status_code
                if is_change and 300 <= status < 400:
                    # The dispatcher words a redirect after a change that
                    # MEHO did not follow, and marks the audit row.
                    raise
                if status in (401, 403):
                    key = self._key(target)
                    credentials = self._credentials.get(key)
                    # A change that already followed a redirect was sent
                    # twice, so it is not sent a third time.
                    sent_twice = is_change and bool(response.history)
                    if (
                        attempt == 1
                        and credentials is not None
                        and not credentials.app_token
                        and not sent_twice
                    ):
                        self._drop_token(target)
                        continue
                    raise auth_error(
                        response, target=target, stage="call", after_relogin=attempt == 2
                    ) from exc
                if status == 404 and not_found_ok:
                    return None
                raise PhpipamApiError(
                    f"phpIPAM answered HTTP {status} to {method} {template}",
                    http_status=status,
                    upstream_message=phpipam_message(response),
                ) from exc
            if not isinstance(body, dict) or body.get("success") is not True:
                # A 2xx answer without phpIPAM's success flag (an empty body,
                # a proxy page, or ``success: false``) is not an answer MEHO
                # can trust: an empty list read from it would look complete.
                message = f"phpIPAM gave no successful answer to {method} {template}"
                if is_change:
                    message += (
                        ". The change may or may not have been made: read the address "
                        "before you try again"
                    )
                raise PhpipamApiError(
                    message,
                    http_status=502,
                    upstream_message=body_message(body),
                )
            return body
        raise AssertionError("unreachable")  # pragma: no cover

    # ------------------------------------------------------------------
    # Fingerprint and probe
    # ------------------------------------------------------------------

    async def fingerprint(
        self,
        target: PhpipamTargetLike,
        operator: Operator | None = None,
    ) -> FingerprintResult:
        """Check that the phpIPAM API answers for this app id. Sends no token.

        ``GET /api/{app_id}/user/`` without a token gets a phpIPAM answer
        (``{code, success, message}``, usually 401 or 403) from every phpIPAM
        1.x. Such an answer means the API is reachable; ``extras.api_code``
        and ``extras.api_message`` say what phpIPAM answered (for example
        "Invalid application id" for a wrong ``extras.app_id``). phpIPAM
        reports no version here, so ``version`` stays ``None``.
        """
        del operator
        probed_at = datetime.now(UTC)
        try:
            config = resolve_target_config(target)
            path = api_path(config.base_path, _USER_PATH, {"app_id": config.app_id})
            client = await self._http_client(target)
            response = await client.get(
                path,
                extensions=self._request_extensions(target),
            )
            body: Any = response.json()
        except (httpx.HTTPError, OSError, ValueError, RuntimeError) as exc:
            return unreachable_fingerprint(
                exc,
                vendor="phpipam",
                product="phpipam",
                probe_method=_PROBE_METHOD,
                probed_at=probed_at,
            )
        if not (isinstance(body, dict) and "code" in body and "success" in body):
            return FingerprintResult(
                vendor="phpipam",
                product="phpipam",
                reachable=False,
                probed_at=probed_at,
                probe_method=_PROBE_METHOD,
                reason="other",
                extras={"error": "the answer is not a phpIPAM API answer"},
            )
        return FingerprintResult(
            vendor="phpipam",
            product="phpipam",
            version=None,
            reachable=True,
            probed_at=probed_at,
            probe_method=_PROBE_METHOD,
            extras={
                "app_id": config.app_id,
                "api_code": body.get("code"),
                "api_message": phpipam_message(response),
            },
        )

    async def probe(self, target: PhpipamTargetLike) -> ProbeResult:
        """Check the target with the same call as :meth:`fingerprint`."""
        fp = await self.fingerprint(target)
        if fp.reachable:
            return ProbeResult(ok=True, probed_at=fp.probed_at)
        return ProbeResult(
            ok=False, reason=str(fp.extras.get("error", "unreachable")), probed_at=fp.probed_at
        )

    async def execute(
        self,
        target: PhpipamTargetLike,
        op_id: str,
        params: dict[str, Any],
    ) -> OperationResult:
        """Old entry point. Sends the call through the dispatcher.

        This path runs as MEHO's system identity, which cannot read the
        target's secret, so a phpIPAM call through it fails on purpose.
        """
        from uuid import UUID

        from meho_backplane.auth.operator import TenantRole
        from meho_backplane.operations import dispatch

        operator = Operator(
            sub="system:phpipam-rest-connector-shim",
            name=None,
            email=None,
            raw_jwt="",
            tenant_id=UUID(int=0),
            tenant_role=TenantRole.OPERATOR,
            in_code_kind="system",
        )
        return await dispatch(
            operator=operator,
            connector_id=f"{self.impl_id}-{self.version}",
            op_id=op_id,
            target=target,
            params=params,
        )

    # ------------------------------------------------------------------
    # Typed operations (bodies in reads.py and writes.py)
    # ------------------------------------------------------------------

    async def subnet_list(
        self, operator: Operator, target: PhpipamTargetLike, params: dict[str, Any]
    ) -> dict[str, Any]:
        """``phpipam.subnet.list``: subnets and how full each is."""
        from meho_backplane.connectors.phpipam.reads import subnet_list_impl

        return await subnet_list_impl(self, operator, target, params)

    async def subnet_free_addresses(
        self, operator: Operator, target: PhpipamTargetLike, params: dict[str, Any]
    ) -> dict[str, Any]:
        """``phpipam.subnet.free_addresses``: free addresses of one subnet."""
        from meho_backplane.connectors.phpipam.reads import free_addresses_impl

        return await free_addresses_impl(self, operator, target, params)

    async def address_reserve(
        self, operator: Operator, target: PhpipamTargetLike, params: dict[str, Any]
    ) -> dict[str, Any]:
        """``phpipam.address.reserve``: reserve one address (waits for approval)."""
        from meho_backplane.connectors.phpipam.writes import reserve_impl

        return await reserve_impl(self, operator, target, params)

    async def address_release(
        self, operator: Operator, target: PhpipamTargetLike, params: dict[str, Any]
    ) -> dict[str, Any]:
        """``phpipam.address.release``: release one address (waits for approval)."""
        from meho_backplane.connectors.phpipam.writes import release_impl

        return await release_impl(self, operator, target, params)
