# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""``vault.auth.approle.generate_secret_id``: make a SecretID and store it in Vault.

A SecretID is the password half of an AppRole login. MEHO makes it and
writes it to the Vault KV place the caller names in ``store.vault_kv``, on
the same Vault target. The answer holds the place, a fingerprint and the
length of the SecretID, the SecretID accessor and its TTL. The SecretID is
in no answer, audit row, approval card or run record.

Steps, in this order:

1. **Check the place before the SecretID exists.** A call without
   ``store.vault_kv`` is refused by the params check
   (:func:`check_secret_id_store`), before the call can wait for approval.
   The handler checks the path shape and the tenant scope of the path.
2. **Make the SecretID** (``POST auth/<mount>/role/<role>/secret-id``).
3. **Write it** with the ``vault.kv.patch`` handler (``vault.kv.put`` with
   ``cas=0`` when the item is new, so a path another writer made in the
   meantime is kept and the call fails instead).
4. **Clean up on failure.** When the write fails, also on a cancellation,
   MEHO destroys the new SecretID by its accessor, so no SecretID exists
   that nobody can read. The error says whether that worked.

Errors name the exception class only. The Vault client message is never
passed on.

The approval card (:func:`_generate_secret_id_preview`) shows the role, the
AppRole mount, the CIDR lists the call sets and the KV place, with the same
defaults the handler uses. It reads no Vault and holds no SecretID.
"""

from __future__ import annotations

import asyncio
from collections.abc import Mapping
from typing import Any, Final

import hvac.exceptions
import structlog

from meho_backplane.auth.operator import Operator
from meho_backplane.auth.principal_block_run import cleanup_without_block_check, note_not_removed
from meho_backplane.auth.send_check import to_thread_checked
from meho_backplane.connectors.vault import ops as _kv_ops
from meho_backplane.connectors.vault.ops_auth import _reclassify_not_found
from meho_backplane.connectors.vault.path_params import MOUNT, NAME, check_path_params, path_param
from meho_backplane.connectors.vault.target_auth import vault_client_for_target
from meho_backplane.connectors.vault.tenant_scope import (
    VaultTenantScopeError,
    enforce_tenant_scope,
)
from meho_backplane.operations._preview import (
    PreviewContext,
    _redact_echoed_params,
    register_preview_builder,
)
from meho_backplane.operations._secret_values import register_plain_fields
from meho_backplane.operations._validate import params_problem, register_params_check

__all__ = [
    "DEFAULT_SECRET_ID_FIELD",
    "GENERATE_SECRET_ID_OP",
    "SecretIdStoreError",
    "check_secret_id_store",
    "vault_auth_approle_generate_secret_id",
]

_log = structlog.get_logger(__name__)

GENERATE_SECRET_ID_OP: Final = "vault.auth.approle.generate_secret_id"

#: The KV field the SecretID is written under when the caller names none.
DEFAULT_SECRET_ID_FIELD: Final = "secret_id"
_DEFAULT_KV_MOUNT: Final = "secret"

#: The one sentence a call without a place gets.
_NEEDS_STORE: Final = (
    "Set store.vault_kv.path (and optionally field and mount): MEHO writes the new "
    "SecretID to that Vault KV place and answers with the place, never the SecretID."
)


class SecretIdStoreError(Exception):
    """The op stopped. The message is MEHO's own text and never holds the SecretID.

    The same text is ``remediation``, so the caller still reads it when the
    dispatcher withholds error messages of a secret-bearing op.
    """

    def __init__(self, message: str) -> None:
        super().__init__(message)
        self.remediation = message


def _kv_store(params: Mapping[str, Any]) -> Mapping[str, Any] | None:
    store = params.get("store")
    kv = store.get("vault_kv") if isinstance(store, Mapping) else None
    return kv if isinstance(kv, Mapping) and kv.get("path") else None


#: The path check of ``role_name`` and ``mount``. This op has one params check,
#: so :func:`check_secret_id_store` runs it first.
_check_path_params: Final = check_path_params(GENERATE_SECRET_ID_OP)


def check_secret_id_store(params: dict[str, Any]) -> dict[str, Any] | None:
    """Params check: refuse a bad role or mount, or a call without ``store.vault_kv``.

    Both run before the call can wait for approval.
    """
    problem = _check_path_params(params)
    if problem is not None:
        return problem
    if _kv_store(params) is None:
        return params_problem("store.vault_kv.path", "a Vault KV path", _NEEDS_STORE)
    return None


def _destination_parts(kv: Mapping[str, Any]) -> tuple[str, str, str]:
    """``(mount, path, field)`` of the KV place, with defaults. No check."""
    mount = str(kv.get("mount") or "").strip() or _DEFAULT_KV_MOUNT
    path = str(kv["path"]).strip()
    field_name = str(kv.get("field") or "").strip() or DEFAULT_SECRET_ID_FIELD
    return mount, path, field_name


def _destination(operator: Operator, kv: Mapping[str, Any]) -> tuple[str, str, str]:
    """``(mount, path, field)`` with defaults, after the path shape and tenant checks."""
    mount, path, field_name = _destination_parts(kv)
    try:
        _kv_ops._extract_mount_and_path("vault.kv.patch", {"mount": mount, "path": path})
        enforce_tenant_scope(operator, mount=mount, path=path, read_only=False)
    except (VaultTenantScopeError, _kv_ops.VaultPathShapeError) as exc:
        raise SecretIdStoreError(f"{exc} No SecretID was made.") from None
    return mount, path, field_name


async def _write(
    operator: Operator, target: Any, dest: tuple[str, str, str], secret_id: str
) -> dict[str, Any]:
    """Merge the SecretID into the KV item; create the item only when it is still missing."""
    mount, path, field_name = dest
    kv_params = {"mount": mount, "path": path, "data": {field_name: secret_id}}
    try:
        written = await _kv_ops.vault_kv_patch(operator, target, kv_params)
    except hvac.exceptions.InvalidPath:
        written = await _kv_ops.vault_kv_put(operator, target, {**kv_params, "cas": 0})
    return {
        "kind": "vault_kv",
        "mount": mount,
        "path": path,
        "field": field_name,
        "version": written.get("version"),
    }


async def _destroy(
    operator: Operator, target: Any, role_name: str, mount: str, accessor: str
) -> bool:
    """Destroy the new SecretID by its accessor. Return whether that worked; never raises."""
    try:
        with cleanup_without_block_check():
            async with vault_client_for_target(operator, target) as client:
                await to_thread_checked(
                    client.auth.approle.destroy_secret_id_accessor,
                    role_name=role_name,
                    secret_id_accessor=accessor,
                    mount_point=mount,
                )
    except Exception as exc:
        _log.warning("vault_secret_id_destroy_failed", accessor=accessor, error=type(exc).__name__)
        note_not_removed(f"the new SecretID with accessor {accessor} was not destroyed")
        return False
    return True


async def vault_auth_approle_generate_secret_id(
    operator: Operator, target: Any, params: dict[str, Any]
) -> dict[str, Any]:
    """Make a SecretID for an AppRole and write it to ``store.vault_kv``; return no SecretID.

    Op-id: ``vault.auth.approle.generate_secret_id``. Each call makes a new
    SecretID, so the op is non-idempotent. See the module docstring for the
    steps. A missing role under a mounted backend raises
    :class:`hvac.exceptions.InvalidPath`; an AppRole backend that is not
    mounted raises ``VaultAuthBackendNotMountedError``.
    """
    kv = _kv_store(params)
    if kv is None:
        raise SecretIdStoreError(_NEEDS_STORE)
    dest = _destination(operator, kv)
    role_name: str = path_param(params, "role_name", NAME)
    mount: str = path_param(params, "mount", MOUNT, default="approle")

    kwargs: dict[str, Any] = {"role_name": role_name, "mount_point": mount}
    for name in ("metadata", "cidr_list", "token_bound_cidrs"):
        if params.get(name) is not None:
            kwargs[name] = params[name]

    async with vault_client_for_target(operator, target) as client:
        try:
            payload = await to_thread_checked(client.auth.approle.generate_secret_id, **kwargs)
        except hvac.exceptions.InvalidPath as exc:
            await _reclassify_not_found(client, exc, mount=mount, backend="approle")

    # Imported here: the secret package registers the Keycloak and Linux
    # connectors, so a module-level import would load them with Vault.
    from meho_backplane.connectors.secret.endpoints import SecretMaterial

    data = dict(payload["data"])
    accessor = str(data.get("secret_id_accessor") or "")
    try:
        material = SecretMaterial(str(data["secret_id"]))
        stored_to = await _write(operator, target, dest, str(data["secret_id"]))
    except BaseException as exc:
        destroyed = bool(accessor) and await asyncio.shield(
            _destroy(operator, target, role_name, mount, accessor)
        )
        if not isinstance(exc, Exception):
            raise
        outcome = (
            "MEHO destroyed the new SecretID"
            if destroyed
            else f"MEHO could NOT destroy the new SecretID (accessor {accessor!r})"
        )
        raise SecretIdStoreError(
            f"{GENERATE_SECRET_ID_OP}: the new SecretID could not be written to Vault KV "
            f"{dest[0]}/{dest[1]} ({type(exc).__name__}); {outcome}. Check that the write "
            "is allowed there and call the operation again."
        ) from None

    result: dict[str, Any] = {
        "role_name": role_name,
        "mount": mount,
        "status": "stored",
        "stored_to": stored_to,
        "value_fingerprint": material.fingerprint,
        "length": material.length,
    }
    if accessor:
        result["secret_id_accessor"] = accessor
    if "secret_id_ttl" in data:
        result["secret_id_ttl"] = data["secret_id_ttl"]
    return result


async def _generate_secret_id_preview(ctx: PreviewContext) -> dict[str, Any] | None:
    """Approval card: which role gets a SecretID, from where it may log in, where it goes.

    A CIDR list or ``metadata`` is shown only when the call sets it; without
    a CIDR list the role's own bindings apply. ``metadata`` goes into the
    token's metadata and can feed policy templates, so the approver sees it,
    with values under secret-looking keys and secret-looking values (a
    bearer token, a JWT) hidden. The mount is cleaned like
    :func:`path_param` cleans it, so the card names the mount the call uses.
    """
    params = ctx.params
    preview: dict[str, Any] = {
        "resource": "approle_secret_id",
        "mount": str(params.get("mount") or "").strip().strip("/") or "approle",
        "role_name": str(params.get("role_name", "")).strip(),
    }
    for name in ("cidr_list", "token_bound_cidrs"):
        if isinstance(params.get(name), list):
            preview[name] = [str(cidr) for cidr in params[name]]
    if isinstance(params.get("metadata"), Mapping):
        tenant = str(ctx.operator.tenant_id) if ctx.operator.tenant_id is not None else None
        preview["metadata"] = _redact_echoed_params(
            dict(params["metadata"]),
            connector_id=ctx.connector_id,
            tenant=tenant,
            op_id=ctx.descriptor.op_id,
        )
    kv = _kv_store(params)
    if kv is not None:
        mount, path, field_name = _destination_parts(kv)
        preview["stored_to"] = {
            "kind": "vault_kv",
            "mount": mount,
            "path": path,
            "field": field_name,
        }
    return preview


register_params_check(GENERATE_SECRET_ID_OP, check_secret_id_store)
register_preview_builder(GENERATE_SECRET_ID_OP, _generate_secret_id_preview)
# The accessor is a handle to destroy the SecretID, the TTL a number of
# seconds. Neither is the SecretID.
register_plain_fields(GENERATE_SECRET_ID_OP, ("secret_id_accessor", "secret_id_ttl"))
