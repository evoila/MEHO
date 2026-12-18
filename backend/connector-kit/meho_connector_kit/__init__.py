# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The connector kit: the MEHO names a connector package may import.

A connector package imports MEHO only through this module. The names in
``__all__`` are the promise. Every other MEHO module is private to the core
and can change in any release.

The kit has its own version (the version of the ``meho-connector-kit``
package). A package states the kit versions it fits in its
``pyproject.toml``, for example ``dependencies = ["meho-connector-kit>=1.0,<2"]``.

``backend/connector-kit/kit-names.json`` lists every name with its inputs.
``backend/tests/test_connector_kit.py`` fails when the code and that file
differ. To change the kit, run ``uv run python -m
scripts.write_connector_kit_names`` in ``backend/``: it writes the file again
and raises the kit version. See ``docs/codebase/connector-packages.md``,
"The connector kit", and the decision record
``docs/decisions/2026-11-01-connector-kit.md``.
"""

from collections.abc import Awaitable, Callable, Mapping
from typing import Any, Literal, Protocol

import httpx
from sqlalchemy.ext.asyncio import AsyncSession

from meho_backplane.auth.operator import Operator
from meho_backplane.auth.principal_block import PrincipalBlockedStepError, check_before_send
from meho_backplane.auth.vault import VaultClientError
from meho_backplane.connectors._shared.cache_key import DEFAULT_PORTS, TenantScopedTargetLike
from meho_backplane.connectors._shared.cache_key import target_cache_key as _target_cache_key
from meho_backplane.connectors._shared.credential_backend import CredentialsReadError
from meho_backplane.connectors._shared.http_client import build_http_client
from meho_backplane.connectors._shared.login_mark import login_request
from meho_backplane.connectors._shared.system_operator import (
    is_system_operator,
    synthesise_system_operator,
)
from meho_backplane.connectors._shared.secret_readers import DEFAULT_READ_TTL_SECONDS
from meho_backplane.connectors._shared.token_cache import BaseTokenCache as _BaseTokenCache
from meho_backplane.connectors._shared.vault_creds import (
    OperatorTokenRequiredError,
    VaultCredentialsReadError,
    load_param_secret_data,
    load_vault_secret_data,
    strip_credential_value,
)
from meho_backplane.connectors._shared.vcf_auth import (
    AUTH_REASON_MISSING_RIGHT,
    ConnectorAuthError,
    is_acceptable_auth_model,
)
from meho_backplane.connectors.adapters.http import HttpConnector
from meho_backplane.connectors.base import Connector, ConnectorOwnMessage, ConnectorUpstreamError
from meho_backplane.connectors.registry import register_connector_v2
from meho_backplane.connectors.schemas import (
    AuthModel,
    FingerprintResult,
    OperationResult,
    ProbeResult,
)
from meho_backplane.connectors.target_form import CredentialField, CredentialWay, TargetField
from meho_backplane.op_classes import (
    declare_op_classes,
    declare_per_call_approval,
    declare_root_shell,
)
from meho_backplane.operations._preview import (
    PermissionPreflight,
    PreviewBuilder,
    PreviewContext,
    register_permission_preflight,
    register_preview_builder,
)
from meho_backplane.operations._validate import compute_audit_digest_hash
from meho_backplane.operations.caller_address import CALLER_ADDRESS_MARKER
from meho_backplane.operations.dead_handler_sweep import RetiredOp, register_retired_operations
from meho_backplane.operations.ingest.catalog import register_connector_catalog
from meho_backplane.operations.switch_params import FILE_REF_PARAMS_SWITCH, SWITCH_MARKER
from meho_backplane.operations.typed_register import (
    TypedOpHandler,
    register_typed_op_registrar,
)
from meho_backplane.operations.typed_register import (
    register_typed_operation as _register_typed_operation,
)
from meho_backplane.retrieval.embedding import EmbeddingService


class Target(Protocol):
    """The target fields a connector may read.

    MEHO hands a connector one of two kinds of target: the database row
    (``meho_backplane.db.models.Target``) or the read model
    (``meho_backplane.targets.schemas.Target``). Both have these six fields.
    Any other field of a target is private to the core.

    The fields are read-only. A ``Target`` fits every kit function that
    takes a target: :func:`load_vault_secret_data`,
    :func:`load_param_secret_data`, :func:`target_cache_key` and
    :class:`BaseTokenCache`.
    """

    @property
    def name(self) -> str:
        """The target's name, unique in its tenant."""
        ...

    @property
    def host(self) -> str:
        """The host name or address MEHO connects to."""
        ...

    @property
    def extras(self) -> Mapping[str, Any]:
        """Settings of the target that only its connector reads."""
        ...

    @property
    def auth_model(self) -> str:
        """How the target logs in: a value of :class:`AuthModel`."""
        ...

    @property
    def verify_tls(self) -> bool:
        """Whether MEHO checks the target's TLS certificate."""
        ...

    @property
    def secret_ref(self) -> str | None:
        """Where the target's secret is in Vault, or ``None``."""
        ...


def target_cache_key(target: Target) -> tuple[str, str]:
    """Return the cache key of *target*: one entry per target, tenants apart.

    Use it as the key of a cache that a connector keeps across calls, for
    example a client pool or a login token. The key is made of the target's
    tenant and its row id. Those fields are private to the core, so a
    connector asks the kit for the key and never reads them itself.

    Raises :class:`TypeError` for an object without them, for example a test
    stub that only has the six fields of :class:`Target`.
    """
    return _target_cache_key(_tenant_scoped(target, "target_cache_key"))


def _tenant_scoped(target: Target, what: str) -> TenantScopedTargetLike:
    """Return *target* with its private tenant identity, or raise :class:`TypeError`."""
    if not isinstance(target, TenantScopedTargetLike):
        raise TypeError(
            f"target {getattr(target, 'name', '?')!r} has no tenant identity; "
            f"{what} needs the target MEHO hands to the connector"
        )
    return target


class BaseTokenCache[S, T]:
    """One login token per target and secret reference, kept across calls.

    ``S`` is what *read_secret* returns (the credential), ``T`` the kept
    token. A caller gets a kept token only after their own read of the
    target's secret passed in the last ``reader_ttl_seconds``. A call
    without a person's or machine's own token raises
    :class:`OperatorTokenRequiredError`. MEHO's own probe reads the secret
    and logs in every time, and its token is never kept.

    The keys use the target's tenant and row id, which are private to the
    core. Like :func:`target_cache_key`, the cache raises
    :class:`TypeError` for a target without them.
    """

    def __init__(self, *, reader_ttl_seconds: float = DEFAULT_READ_TTL_SECONDS) -> None:
        self._cache: _BaseTokenCache[S, T] = _BaseTokenCache(reader_ttl_seconds=reader_ttl_seconds)

    async def get(
        self,
        target: Target,
        operator: Operator,
        *,
        read_secret: Callable[[], Awaitable[S]],
        login: Callable[[S], Awaitable[T]],
    ) -> T:
        """Return the token of *target* for *operator*; see the class text."""
        return await self._cache.get(
            _tenant_scoped(target, "BaseTokenCache"),
            operator,
            read_secret=read_secret,
            login=login,
        )

    async def forget(self, target: Target) -> None:
        """Drop every token and every read of *target*."""
        await self._cache.forget(_tenant_scoped(target, "BaseTokenCache"))

    async def clear(self) -> None:
        """Drop every token and every read."""
        await self._cache.clear()


async def register_typed_operation(
    *,
    product: str,
    version: str,
    impl_id: str,
    op_id: str,
    handler: TypedOpHandler,
    summary: str,
    description: str,
    parameter_schema: dict[str, Any],
    when_to_use: str | None,
    response_schema: dict[str, Any] | None = None,
    group_key: str | None = None,
    tags: list[str] | None = None,
    safety_level: Literal["safe", "caution", "dangerous", "destructive"] = "safe",
    requires_approval: bool = False,
    hard_to_undo: Literal["deletes", "stops", "overwrites"] | None = None,
    changes_rights: bool = False,
    credential: Literal["none", "read", "mint", "write", "use"] | None = None,
    caller_address: bool | None = None,
    effect: Literal["read", "change"] | None = None,
    deletes: bool | None = None,
    cannot_be_undone: bool | None = None,
    runs_caller_code: bool | None = None,
    turns_off_safeguard: bool | None = None,
    interrupts_service: bool | None = None,
    level_reason: str | None = None,
    llm_instructions: dict[str, Any] | None = None,
    custom_description: str | None = None,
    session: AsyncSession | None = None,
    embedding_service: EmbeddingService | None = None,
) -> None:
    """Register one typed operation of a connector package.

    The inputs are those of the core's registration function, which
    describes each of them. ``changes_rights`` keeps the default of the
    released kit: a package that leaves it out declares ``False``. A
    package that leaves out ``credential`` or ``caller_address`` keeps its
    level and its approval mark, and MEHO writes one warning that names the
    missing facts.
    """
    await _register_typed_operation(
        product=product,
        version=version,
        impl_id=impl_id,
        op_id=op_id,
        handler=handler,
        summary=summary,
        description=description,
        parameter_schema=parameter_schema,
        when_to_use=when_to_use,
        response_schema=response_schema,
        group_key=group_key,
        tags=tags,
        safety_level=safety_level,
        requires_approval=requires_approval,
        hard_to_undo=hard_to_undo,
        changes_rights=changes_rights,
        credential=credential,
        caller_address=caller_address,
        effect=effect,
        deletes=deletes,
        cannot_be_undone=cannot_be_undone,
        runs_caller_code=runs_caller_code,
        turns_off_safeguard=turns_off_safeguard,
        interrupts_service=interrupts_service,
        level_reason=level_reason,
        llm_instructions=llm_instructions,
        custom_description=custom_description,
        session=session,
        embedding_service=embedding_service,
    )


def _port_or_default(url: httpx.URL) -> int | None:
    """The port of *url*, or the default port of its scheme."""
    return url.port if url.port is not None else DEFAULT_PORTS.get(url.scheme)


async def send_login_request(
    connector: HttpConnector,
    target: Target,
    method: str,
    url: str,
    *,
    json: object = None,
    data: Mapping[str, str] | None = None,
    headers: Mapping[str, str] | None = None,
) -> httpx.Response:
    """Send one login request for *target* through the client of *connector*.

    The request goes out on the pooled client of :class:`HttpConnector`,
    inside :func:`login_request`. So MEHO treats it as a login: it follows a
    redirect only on the same scheme, host and port. *url* is a path on the
    target or a full address. A path, or a full address on the target's
    host and port, uses the target's TLS setting and TLS server name. A
    full address on any other host or port gets the normal certificate
    check of the system trust store. Check the answer before you read it,
    for example with ``response.raise_for_status()``.
    """
    client = await connector._http_client(target)
    sent_to = httpx.URL(url)
    on_target_host = not sent_to.is_absolute_url or (
        sent_to.host == client.base_url.host
        and _port_or_default(sent_to) == _port_or_default(client.base_url)
    )
    extensions = connector._request_extensions(target) if on_target_host else {}
    with login_request():
        return await client.request(
            method, url, json=json, data=data, headers=headers, extensions=extensions
        )


__all__ = [
    "AUTH_REASON_MISSING_RIGHT",
    "CALLER_ADDRESS_MARKER",
    "FILE_REF_PARAMS_SWITCH",
    "SWITCH_MARKER",
    "AuthModel",
    "BaseTokenCache",
    "Connector",
    "ConnectorAuthError",
    "ConnectorOwnMessage",
    "ConnectorUpstreamError",
    "CredentialField",
    "CredentialWay",
    "CredentialsReadError",
    "EmbeddingService",
    "FingerprintResult",
    "HttpConnector",
    "OperationResult",
    "Operator",
    "OperatorTokenRequiredError",
    "PermissionPreflight",
    "PreviewBuilder",
    "PreviewContext",
    "PrincipalBlockedStepError",
    "ProbeResult",
    "RetiredOp",
    "Target",
    "TargetField",
    "VaultClientError",
    "VaultCredentialsReadError",
    "build_http_client",
    "check_before_send",
    "compute_audit_digest_hash",
    "declare_op_classes",
    "declare_per_call_approval",
    "declare_root_shell",
    "is_acceptable_auth_model",
    "is_system_operator",
    "load_param_secret_data",
    "load_vault_secret_data",
    "login_request",
    "register_connector_catalog",
    "register_connector_v2",
    "register_permission_preflight",
    "register_preview_builder",
    "register_retired_operations",
    "register_typed_op_registrar",
    "register_typed_operation",
    "send_login_request",
    "strip_credential_value",
    "synthesise_system_operator",
    "target_cache_key",
]

#: The parts of a class that the kit promises. For any other class in
#: ``__all__`` the kit promises only the name; its insides may change.
_PROMISED_PARTS: dict[str, tuple[str, ...]] = {
    "BaseTokenCache": ("__init__", "get", "forget", "clear"),
    "HttpConnector": (
        "__init__",
        "auth_headers",
        "aclose",
        "trace_response_body",
        "_get_json",
        "_post_json",
    ),
    "CredentialField": ("name", "label", "help", "required", "hidden", "multiline"),
    "CredentialWay": ("key", "label", "fields"),
    "PreviewContext": ("target", "operator", "params", "connector_instance", "connector_id"),
    "Target": ("name", "host", "extras", "auth_model", "verify_tls", "secret_ref"),
    "TargetField": ("key", "label", "help", "required", "kind", "choices", "default"),
}

#: Old kit names: name -> what to use instead. An old name stays for one kit
#: version, then it may go. Only a name listed here in the kit version before
#: may be removed.
_OLD_NAMES: dict[str, str] = {}
