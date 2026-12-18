# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group
# code-quality-allow: file-size — pre-existing >600-line module (per-op
# JSON Schema + LLM-instruction blobs for the 5-op KV-v2 group, ~827
# lines before G0.8-T3 #629). The #629 fix is a localised auth-contract
# change (handler signature + JWT source); a module split is explicitly
# out of scope per the issue ("the fix is localised to the vault
# connector handler"). Splitting tracked separately if it lands.

"""Vault typed-op handlers + ``endpoint_descriptor`` registration helper.

Op-id namespace (v0.2): ``vault.kv.<verb>``.

G3.3-T1 (#366) completes the KV-v2 op group: ``vault.kv.read``
(pre-existing, G0.6-T-Refactor-Vault), plus ``vault.kv.list`` /
``vault.kv.put`` / ``vault.kv.versions`` / ``vault.kv.delete``. The
remaining ``sys`` and ``auth`` read/list groups land in sibling Tasks
under the same Initiative. Secret-engine writes beyond KV-v2
(database/PKI/transit) stay out of scope. ``vault.kv.metadata.delete``
(#3424) adds the permanent removal of a whole secret (every version plus
its metadata) in the ``destructive`` tier.

Mount handling: every KV-v2 handler accepts an optional ``mount``
param defaulting to ``"secret"`` (hvac's ``mount_point`` default).
The consumer wrappers address secrets as ``<mount> <path>``; the
deployment-wide default keeps the pre-existing ``vault.kv.read``
``path``-only call sites working unchanged.

Credential-sensitivity classification: ``vault.kv.read`` and
``vault.kv.list`` are ``credential_read`` per locked decision #3
(docs/decisions/locked-decisions.md). The classifier the G6 broadcast
publisher reads is op-id-based — :func:`meho_backplane.broadcast.\
events.classify_op` consults the ``_CREDENTIAL_READ_OPS`` allowlist,
which already contains both op-ids. The shipped G0.6 substrate has no
per-row ``op_class`` column on ``endpoint_descriptor`` (decision #3
locks the classifier on op-id, not a per-descriptor field), so the
register-time signal is the op-id itself; a regression test pins the
``classify_op`` contract for both ops.

Each handler is an ``async def`` module-level function with the
``(operator, target, params) -> dict[str, Any]`` shape the G0.6
dispatcher (T5 #396) expects from a typed op (see
:func:`~meho_backplane.operations._branches.dispatch_typed`). The JWT
is read from ``operator.raw_jwt`` (request-scoped) and forwarded to
:func:`~meho_backplane.auth.vault.vault_client_for_operator`, never off
the persisted ``Target`` row (G0.8-T3 #629).

Failure handling differs from the pre-G0.6 ``OP_MAP`` model: handlers
now **raise** rather than returning a structured ``OperationResult``.
The dispatcher catches the exception and produces a structured
``connector_error`` :class:`OperationResult` with the exception class
name in ``extras["exception_class"]``. Callers that need to distinguish
login-phase failure (Vault unreachable, role denied) from read-phase
failure (KV miss, malformed payload) read ``extras["exception_class"]``
and map :class:`~meho_backplane.auth.vault.VaultClientError` and
subclasses to "login phase"; everything else is "read phase". The
:mod:`meho_backplane.api.v1.health` route does exactly this mapping for
the federation-proof endpoint.

The handlers open their Vault client through
:func:`~meho_backplane.connectors.vault.target_auth.vault_client_for_target`,
which resolves the per-target role + auth mount (#3274) and forwards them
to ``vault_client_for_operator`` **through the ``_auth_vault`` module
reference**, so the test seam
(``monkeypatch.setattr(vault_module, "_build_client", fake)`` /
``monkeypatch.setattr(vault_module, "vault_client_for_operator", fake)``)
still applies transparently across that one extra hop. Binding a helper
by name (``from ... import _build_client``) would break the monkeypatch
because the local name would still point at the original object.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

import hvac.exceptions

from meho_backplane.auth.operator import Operator
from meho_backplane.auth.secret_read_as import record_caller_kv_read
from meho_backplane.auth.send_check import to_thread_checked
from meho_backplane.auth.store_errors import (
    has_store_detail,
    store_request_id,
    store_status,
    store_text_for_log,
)
from meho_backplane.connectors.vault.kv_tree import folder_max_keys, list_kv_tree
from meho_backplane.connectors.vault.ops_auth import register_vault_auth_operations
from meho_backplane.connectors.vault.ops_auth_write import register_vault_auth_write_operations
from meho_backplane.connectors.vault.ops_userpass_lifecycle import (
    register_vault_userpass_lifecycle_operations,
)
from meho_backplane.connectors.vault.target_auth import vault_client_for_target
from meho_backplane.connectors.vault.tenant_scope import enforce_tenant_scope
from meho_backplane.operations.effect_sentence import register_effect_sentence
from meho_backplane.operations.reveal_console_only import REVEAL_OUTSIDE_CONSOLE_TEXT
from meho_backplane.operations.typed_register import register_typed_operation
from meho_backplane.retrieval.embedding import EmbeddingService

__all__ = [
    "VAULT_KV_READ_PARAMETER_SCHEMA",
    "VAULT_KV_WRITE_CAPABILITIES",
    "VaultPathShapeError",
    "register_vault_typed_operations",
    "vault_capabilities_preflight",
    "vault_capability_preflight",
    "vault_kv_delete",
    "vault_kv_list",
    "vault_kv_metadata_delete",
    "vault_kv_patch",
    "vault_kv_put",
    "vault_kv_read",
    "vault_kv_versions",
    "vault_kv_write_capability_preflight",
    "vault_kv_write_target_path",
]

#: Default KV-v2 mount point. hvac's ``mount_point`` parameter defaults
#: to ``"secret"``; we mirror that so a handler call with no explicit
#: ``mount`` addresses the deployment's default KV-v2 engine. The
#: consumer wrappers pass ``<mount> <path>`` explicitly when the secret
#: lives under a non-default mount.
_DEFAULT_KV_MOUNT = "secret"

#: Shared JSON Schema fragment for the optional ``mount`` param. KV-v2
#: mount names are single path segments (no slashes); ``pattern`` keeps
#: a stray ``"secret/data"`` from being passed where hvac expects the
#: bare mount handle. The leading ``(?=.*\S)`` lookahead rejects an
#: all-whitespace value at validation time (``invalid_params``) rather
#: than letting it slip past ``minLength`` and degrade to an empty
#: mount after the handler's ``.strip()`` — a runtime
#: ``connector_error`` is a worse signal than a clear param-validation
#: failure.
_MOUNT_PROPERTY: dict[str, Any] = {
    "type": "string",
    "minLength": 1,
    "pattern": "^(?=.*\\S)[^/]+$",
    "default": _DEFAULT_KV_MOUNT,
    "description": (
        "KV v2 secret-engine mount point (single path segment, no "
        "slashes). Optional — defaults to 'secret', the deployment-wide "
        "KV-v2 mount. Supply only when the secret lives under a "
        "non-default mount."
    ),
}

#: Shared JSON Schema fragment for the required ``path`` param. Same
#: non-empty / non-whitespace discipline as the pre-existing
#: ``vault.kv.read`` schema.
_PATH_PROPERTY: dict[str, Any] = {
    "type": "string",
    "minLength": 1,
    "pattern": "\\S",
    "description": (
        "KV v2 secret path relative to the mount root, e.g. "
        "'meho/test/federation'. No leading slash, no mount prefix."
    ),
}


class VaultPathShapeError(Exception):
    """A ``vault.kv.*`` call passed a ``path`` that re-includes the mount segment.

    Raised by :func:`_extract_mount_and_path` **before** the hvac call (and
    before the tenant-scope guard) when the supplied ``path`` begins with
    ``"<mount>/"``. hvac addresses a KV-v2 secret as
    ``v1/<mount>/data/<path>``, so a caller that passes the mount as part of
    the ``path`` (``path="secret/meho/test/federation"`` with the default
    ``mount="secret"``) doubles the mount segment to
    ``v1/secret/data/secret/meho/test/federation`` — a path that fails the
    Vault ACL policy and returns an opaque ``Forbidden`` 403,
    indistinguishable from a genuine permission denial. The ``path`` schema
    documents "no mount prefix" (:data:`_PATH_PROPERTY`) but cannot enforce
    it (the mount name is not known at schema-validation time), so this
    runtime guard names the mistake.

    The dispatcher's ``connector_error`` branch wraps the raised exception
    into a structured
    :class:`~meho_backplane.connectors.schemas.OperationResult` with
    ``extras["exception_class"] == "VaultPathShapeError"`` — distinct from
    the ``VaultClientError`` family (login-phase) and from a Vault-side
    ``Forbidden`` (read-phase permission denial), so a caller can tell a
    *local path-shape mistake* apart from a real authorization failure.

    The guard **rejects** rather than silently stripping the prefix: an
    operator whose tenant layout legitimately starts a logical path with the
    mount name (a genuine ``secret/...`` key under a non-default mount)
    would be surprised by a silent rewrite, and the doubled-path failure is
    the common case worth a clear, actionable message. The message names the
    mount-relative form to use; it echoes only the (non-secret) mount/path
    the caller already supplied, never any secret material — following
    ``docs/codebase/error-message-shape.md`` (actionable error over an
    opaque 403).
    """


def _extract_mount_and_path(op_id: str, params: dict[str, Any]) -> tuple[str, str]:
    """Resolve the ``(mount, path)`` pair every KV-v2 handler forwards to hvac.

    Centralises the ``mount`` defaulting + ``.strip()`` the six KV-v2
    handlers (read / list / put / patch / versions / delete) each applied
    inline, and adds a shared **path-shape pre-flight**: a ``path`` that
    begins with ``"<mount>/"`` raises :class:`VaultPathShapeError` before any
    Vault round-trip (and before :func:`enforce_tenant_scope`), so the
    mount-double-prefix mistake surfaces as a clear, actionable error rather
    than the opaque ``Forbidden`` 403 the doubled ``v1/<mount>/data/<mount>/…``
    request would produce.

    The check fires only on the ``"<mount>/"`` *prefix* — a bare
    ``path == mount`` (a legitimate single-segment secret named after the
    mount) is left untouched, matching hvac's ``v1/<mount>/data/<mount>``
    address. ``mount`` is schema-constrained to a single slash-free segment
    (:data:`_MOUNT_PROPERTY`), so ``mount + "/"`` is an unambiguous prefix.
    """
    mount: str = str(params.get("mount", _DEFAULT_KV_MOUNT)).strip()
    path: str = str(params["path"]).strip()

    if path.startswith(mount + "/"):
        relative = path[len(mount) + 1 :]
        raise VaultPathShapeError(
            f"{op_id} path includes the mount segment '{mount}/'; pass the "
            f"mount-relative path instead "
            f"(e.g. {relative!r}, not {path!r})."
        )

    return mount, path


#: JSON Schema 2020-12 for the ``vault.kv.read`` op's ``params`` argument.
#: Captures the same input-validation discipline the pre-G0.6 handler
#: enforced inline (non-empty, non-whitespace string ``path``), but does
#: so via the dispatcher's :class:`Draft202012Validator` rather than an
#: in-handler ``isinstance`` + ``strip()`` check:
#:
#: * ``minLength=1`` rejects ``""``.
#: * ``pattern="\\S"`` rejects whitespace-only strings (``"   "``).
#: * ``additionalProperties=False`` rejects unexpected keys so a typo
#:   like ``{"paht": "..."}`` surfaces as a clear validation error
#:   instead of silently dispatching with a missing ``path``.
#:
#: ``mount`` is the shared optional KV-v2 mount fragment (defaults to
#: ``"secret"``), matching every sibling op (list/put/versions/delete).
#: Path-only ``vault.kv.read`` call sites keep working unchanged — the
#: default resolves the deployment-wide KV-v2 engine — but the consumer
#: wrappers can now address ``<mount> <path>`` for a non-default mount,
#: which is the whole point of Initiative #366 (retiring the
#: ``scripts/_secret-read.sh`` wrapper that derived the mount from the
#: path's first segment).
VAULT_KV_READ_PARAMETER_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "mount": _MOUNT_PROPERTY,
        "path": {
            "type": "string",
            "minLength": 1,
            "pattern": "\\S",
            "description": (
                "KV v2 secret path relative to the mount root, e.g. "
                "'meho/test/federation'. The handler delegates to "
                "client.secrets.kv.v2.read_secret_version(path=...) verbatim."
            ),
        },
    },
    "required": ["path"],
    "additionalProperties": False,
}


#: What the description of ``vault.kv.read`` says about ``reveal_secret``.
#: The Operations page of the web console shows this description too, and a
#: person who is signed in there can ask for the values. So the text says
#: where the call is refused, and how the person gets the values.
_KV_READ_REVEAL_TEXT: str = (
    REVEAL_OUTSIDE_CONSOLE_TEXT
    + " A signed-in person can ask for the values in the web console: after the "
    'request is approved, the person who asked presses "Show value" on the '
    "value page of the request in the web console and sees the values once."
)


#: JSON Schema for the ``vault.kv.read`` response payload. Informational
#: (the dispatcher's default reducer does not validate outbound payloads
#: against them); declared so the meta-tools (T8 #399) can surface
#: it on ``describe_operation`` calls without a schema-construction
#: round-trip.
_VAULT_KV_READ_RESPONSE_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "data": {
            "type": ["object", "null"],
            "description": (
                "KV v2 secret data dict. By default it holds the key names, "
                "and every value is [REDACTED:secret_value]. null when the "
                "version was deleted: it has no data."
            ),
        },
        "version": {
            "type": ["integer", "null"],
            "description": "KV v2 metadata version, or null if the metadata lacked a version key.",
        },
    },
    "required": ["data"],
}


#: ``llm_instructions`` blob the meta-tools (T8) inline verbatim when an
#: LLM is choosing whether to call this op. The shape mirrors the
#: discipline G3.3 (#366) will enforce for the full Vault op surface:
#: when-to-use prose + a parameter-hint block + an output-shape sketch.
_VAULT_KV_READ_LLM_INSTRUCTIONS: dict[str, Any] = {
    "when_to_use": (
        "Read a single KV v2 secret from HashiCorp Vault. Use when the "
        "operator's question names a specific secret path and needs the "
        "key names or the version of that secret. By default the answer "
        "holds the key names and hides every value. Read-only — never "
        "mutates the secret store. Operator identity is forwarded to "
        "Vault via OIDC, so every read shows up in Vault's audit log "
        "attributed to the calling operator."
    ),
    "parameter_hints": {
        "mount": (
            "Optional. KV v2 mount point; defaults to 'secret', the "
            "deployment-wide KV-v2 engine. Supply only when the secret "
            "lives under a non-default mount."
        ),
        "path": (
            "Required. The path under the KV v2 mount (no leading "
            "slash, no mount prefix). With the mount defaulted, the "
            "operator supplies only the path below the mount."
        ),
    },
    "output_shape": (
        "On success: {'data': {<key name>: '[REDACTED:secret_value]', ...}, "
        "'version': <int|null>}. The values are hidden by default. "
        "A deleted version gives 'data': null with its version number. "
        "On failure: the dispatcher wraps the raised exception into a "
        "connector_error OperationResult with extras.exception_class set "
        "to the Vault-side error type ('VaultUnreachableError', "
        "'VaultRoleDeniedError', etc.)."
    ),
}


async def vault_kv_read(operator: Operator, target: Any, params: dict[str, Any]) -> dict[str, Any]:
    """Read a KV v2 secret from Vault via OIDC-forwarded operator JWT.

    Op-id: ``vault.kv.read``.

    Parameters
    ----------
    operator
        Request-scoped operator. ``operator.raw_jwt`` is forwarded to
        :func:`~meho_backplane.auth.vault.vault_client_for_operator` for
        the JWT/OIDC login (G0.8-T3 #629).
    target
        The resolved :class:`~meho_backplane.targets.schemas.Target`
        row (or ``None`` for connector-id-routed calls). Unused by this
        handler — Vault connection params come from settings.
    params
        Already validated by the dispatcher against
        :data:`VAULT_KV_READ_PARAMETER_SCHEMA`. The handler re-extracts
        ``params["path"]`` (schema-guaranteed non-empty, non-whitespace
        string) and the optional ``params["mount"]`` (defaults to
        ``"secret"`` via :data:`_DEFAULT_KV_MOUNT`, forwarded as hvac's
        ``mount_point``).

    Returns
    -------
    dict[str, Any]
        ``{"data": <secret data dict>, "version": <int|None>}``. The
        dispatcher's default reducer passes this dict through as
        :attr:`OperationResult.result` verbatim (it is below the
        reduction threshold).

    Raises
    ------
    meho_backplane.auth.vault.VaultClientError
        ``VaultUnreachableError`` (network/TLS) or ``VaultRoleDeniedError``
        (Vault rejected the JWT for the configured role). The
        dispatcher catches these in its ``connector_error`` branch and
        reports ``extras["exception_class"]`` so callers can map them
        to the login-failure phase.
    KeyError
        A malformed hvac payload (e.g. ``{"data": {}}`` missing the
        nested ``data`` or ``metadata`` keys). Raised by the structural
        unwrap so the dispatcher's ``connector_error`` branch surfaces
        ``exception_class="KeyError"``; callers map non-VaultClientError
        exceptions to the read-failure phase.
    Exception
        Any error raised by hvac's ``read_secret_version`` (permission
        denied, path missing, transient network blip after login). The
        dispatcher's ``connector_error`` branch handles these uniformly.

    The two-phase distinction (login vs read) is preserved through the
    exception class hierarchy: every login-side failure raises a
    :class:`VaultClientError` subclass; every read-side failure raises
    something else. Callers that need to render an operator-actionable
    detail string (``/api/v1/health``) inspect
    ``OperationResult.extras["exception_class"]`` and check
    ``issubclass(...)`` on the class name -- the exception class name
    is the contract, not the hierarchy at runtime.
    """
    # Schema-enforced: ``path`` is a non-empty non-whitespace string. The
    # shared extractor re-strips (the schema permits ``"a "`` — one
    # non-whitespace char — and the wire shape should match what the
    # operator typed) and raises ``VaultPathShapeError`` before any Vault
    # round-trip if ``path`` re-includes the ``"<mount>/"`` segment (#1755).
    mount, path = _extract_mount_and_path("vault.kv.read", params)

    # Defense-in-depth tenant-scope check (#1643): deny a path outside the
    # operator's tenant namespace BEFORE the hvac call. No-op unless
    # ``vault_kv_tenant_scope_prefix`` is configured. Behind the Vault
    # ``meho-mcp`` ACL policy, never a replacement for it. ``read_only``
    # so the platform-path allow-list (health read) applies.
    enforce_tenant_scope(operator, mount=mount, path=path, read_only=True)

    # vault_client_for_operator is accessed via the module reference so
    # test monkeypatches on vault_module._build_client propagate through
    # the call chain. It reads operator.raw_jwt for the JWT/OIDC login.
    async with vault_client_for_target(operator, target) as client:
        secret_payload = await to_thread_checked(
            client.secrets.kv.v2.read_secret_version,
            path=path,
            mount_point=mount,
            raise_on_deleted_version=False,
        )
        record_caller_kv_read(operator, secret_payload)
        # Structural unwrap -- raises KeyError on a malformed hvac
        # payload (e.g. ``{"data": {}}`` missing the nested ``data`` or
        # ``metadata`` keys). The dispatcher's ``connector_error``
        # branch turns the KeyError into a structured ``OperationResult``;
        # callers read ``extras["exception_class"]`` to distinguish
        # this read-phase failure from a login-phase failure (which
        # raises a ``VaultClientError`` subclass instead).
        data = secret_payload["data"]
        secret_data = data["data"]
        metadata = data["metadata"]
        version = metadata.get("version")
        return {"data": secret_data, "version": version}


# ---------------------------------------------------------------------------
# vault.kv.list — list keys at a KV-v2 path
# ---------------------------------------------------------------------------

#: ``vault.kv.list`` param schema. ``path`` here is a *folder* path
#: (Vault returns the key names directly beneath it); an empty path
#: lists the mount root, so ``path`` stays required for an unambiguous
#: agent call but the value may be a single segment.
VAULT_KV_LIST_PARAMETER_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "mount": _MOUNT_PROPERTY,
        "path": _PATH_PROPERTY,
        "recursive": {
            "type": "boolean",
            "default": False,
            "description": (
                "Optional. True lists every secret under the folder, also in "
                "sub-folders, as paths relative to the folder (for example "
                "'run1/token'). Folder entries are then left out. A folder with "
                "more secrets than the vault_kv_folder_max_keys setting "
                "(default 500) is refused."
            ),
        },
    },
    "required": ["path"],
    "additionalProperties": False,
}

_VAULT_KV_LIST_RESPONSE_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "keys": {
            "type": "array",
            "items": {"type": "string"},
            "description": (
                "Key names directly beneath the path. Folder entries are suffixed "
                "with '/'. With recursive=true: every secret path under the "
                "folder, relative to it, and no folder entries."
            ),
        },
    },
    "required": ["keys"],
}

_VAULT_KV_LIST_LLM_INSTRUCTIONS: dict[str, Any] = {
    "when_to_use": (
        "List the key names at a KV v2 folder path (e.g. 'what secrets "
        "exist under meho/test/?'). Read-only — never mutates the "
        "store. Returns only key names, never values: Vault does not "
        "expose secret content through the list endpoint. Folder "
        "entries are suffixed with '/'."
    ),
    "parameter_hints": {
        "mount": (
            "Optional. KV v2 mount point; defaults to 'secret'. Supply "
            "only for a non-default mount."
        ),
        "path": (
            "Required. The folder path under the mount whose immediate "
            "children to list. Listing a leaf (a secret, not a folder) "
            "returns an empty key list."
        ),
        "recursive": (
            "Optional, default false. True returns every secret under the "
            "folder, also in sub-folders, as paths relative to the folder. "
            "Use it to get the 'keys' list for vault.kv.folder.delete."
        ),
    },
    "output_shape": (
        "On success: {'keys': [<name>, ...]}; an empty or missing "
        "folder returns {'keys': []}. On failure: the "
        "dispatcher wraps the raised exception into a connector_error "
        "OperationResult with extras.exception_class set to the "
        "Vault-side error type."
    ),
}


async def vault_kv_list(operator: Operator, target: Any, params: dict[str, Any]) -> dict[str, Any]:
    """List key names at a KV v2 folder path.

    Op-id: ``vault.kv.list``. Read-only. Classified ``credential_read``
    (decision #3) — the broadcast publisher emits aggregate-only for
    this op-id even though the response carries no secret values, since
    key names themselves can leak structure.

    Delegates to hvac's ``secrets.kv.v2.list_secrets`` (the underlying
    ``LIST /v1/<mount>/metadata/<path>`` call). Vault answers a LIST on
    an empty or missing folder with a 404, which hvac raises as
    ``InvalidPath``; that is an empty folder, not an error, so it
    returns ``{"keys": []}``. Any other error (for example a
    ``Forbidden`` permission denial) is raised unchanged. Raises on a
    malformed hvac payload so the dispatcher's ``connector_error``
    branch surfaces a structured error rather than an unhandled
    exception.

    With ``recursive=true`` it walks every sub-folder
    (:func:`~meho_backplane.connectors.vault.kv_tree.list_kv_tree`) and
    returns the secret paths relative to the folder. A folder with more
    secrets than the ``vault_kv_folder_max_keys`` setting raises
    :class:`~meho_backplane.connectors.vault.kv_tree.VaultFolderTooLargeError`.
    """
    # Shared mount/path extraction + path-shape pre-flight (#1755).
    mount, path = _extract_mount_and_path("vault.kv.list", params)

    # Tenant-scope guard (#1643) — see vault_kv_read. Read-only op.
    enforce_tenant_scope(operator, mount=mount, path=path, read_only=True)

    async with vault_client_for_target(operator, target) as client:
        if params.get("recursive") is True:
            tree = await list_kv_tree(
                client, mount=mount, path=path.strip("/"), max_keys=folder_max_keys()
            )
            return {"keys": tree}
        try:
            list_payload = await to_thread_checked(
                client.secrets.kv.v2.list_secrets,
                path=path,
                mount_point=mount,
            )
        except hvac.exceptions.InvalidPath:
            return {"keys": []}
        # Structural unwrap -- raises KeyError on a malformed hvac
        # payload (missing the nested ``data``/``keys`` keys). The
        # dispatcher's ``connector_error`` branch turns the KeyError
        # into a structured OperationResult.
        keys = list_payload["data"]["keys"]
        return {"keys": keys}


# ---------------------------------------------------------------------------
# vault.kv.put — write a new secret version
# ---------------------------------------------------------------------------

#: ``vault.kv.put`` param schema. ``data`` is the secret key/value
#: object; ``cas`` is the optional Check-And-Set version guard (0 ⇒
#: create-only, N ⇒ update-only-if-current-version-is-N).
VAULT_KV_PUT_PARAMETER_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "mount": _MOUNT_PROPERTY,
        "path": _PATH_PROPERTY,
        "data": {
            "type": "object",
            "minProperties": 1,
            "description": (
                "Secret key/value object to write as a new version. "
                "Replaces the latest version wholesale — KV v2 does not "
                "merge; carry forward any keys that must survive."
            ),
        },
        "cas": {
            "type": "integer",
            "minimum": 0,
            "description": (
                "Optional Check-And-Set guard. 0 ⇒ write only if the "
                "key does not yet exist. N ⇒ write only if the current "
                "version is exactly N. Omit to write unconditionally."
            ),
        },
    },
    "required": ["path", "data"],
    "additionalProperties": False,
}

_VAULT_KV_PUT_RESPONSE_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "version": {
            "type": ["integer", "null"],
            "description": "The newly written KV v2 version number.",
        },
    },
    "required": ["version"],
}

_VAULT_KV_PUT_LLM_INSTRUCTIONS: dict[str, Any] = {
    "when_to_use": (
        "Write a new version of a KV v2 secret. Mutating — creates a "
        "new version (KV v2 keeps history). The write REPLACES the "
        "latest version wholesale; KV v2 does not merge, so include "
        "every key that must survive. Use 'cas' to make the write "
        "conditional and avoid clobbering a concurrent change."
    ),
    "parameter_hints": {
        "mount": "Optional. KV v2 mount point; defaults to 'secret'.",
        "path": "Required. The secret path under the mount.",
        "data": (
            "Required. The full key/value object for the new version. "
            "Not a patch — omitted keys are dropped from the new "
            "version."
        ),
        "cas": (
            "Optional. 0 to require the key be absent (create), N to "
            "require the current version be N (optimistic lock)."
        ),
    },
    "output_shape": (
        "On success: {'version': <new int version>}. On failure: a "
        "connector_error OperationResult with extras.exception_class — "
        "a CAS mismatch surfaces as hvac's InvalidRequest class."
    ),
}


async def vault_kv_put(operator: Operator, target: Any, params: dict[str, Any]) -> dict[str, Any]:
    """Write a new version of a KV v2 secret.

    Op-id: ``vault.kv.put``. Mutating (``op_class=write``,
    ``safety_level=dangerous``). Delegates to hvac's
    ``secrets.kv.v2.create_or_update_secret`` (``POST
    /v1/<mount>/data/<path>``). The structural unwrap raises on a
    malformed hvac payload so the dispatcher reports a structured
    ``connector_error``.
    """
    # Shared mount/path extraction + path-shape pre-flight (#1755).
    mount, path = _extract_mount_and_path("vault.kv.put", params)
    secret: dict[str, Any] = params["data"]
    cas = params.get("cas")

    # Tenant-scope guard (#1643) — see vault_kv_read. Mutating put: the
    # platform-path allow-list does NOT apply (read-only only, #1725 M1).
    enforce_tenant_scope(operator, mount=mount, path=path, read_only=False)

    async with vault_client_for_target(operator, target) as client:
        write_payload = await to_thread_checked(
            client.secrets.kv.v2.create_or_update_secret,
            path=path,
            secret=secret,
            cas=cas,
            mount_point=mount,
        )
        version = write_payload["data"]["version"]
        return {"version": version}


# ---------------------------------------------------------------------------
# vault.kv.patch — merge-write fields onto the current version
# ---------------------------------------------------------------------------

#: ``vault.kv.patch`` param schema. ``data`` carries only the fields to
#: merge; unlike ``kv.put`` it is NOT the full secret body. hvac 2.4.0's
#: ``secrets.kv.v2.patch`` does not send Vault's native ``PATCH``. It
#: reads the current version (``GET <mount>/data/<path>``), merges
#: ``data`` over the top-level keys with ``dict.update``, and writes the
#: result back (``POST <mount>/data/<path>``) with ``cas`` set to the
#: version it read, so a concurrent write makes the patch fail instead of
#: overwriting it. The handler exposes no ``cas`` parameter of its own.
#:
#: ``data``'s values are constrained to a *recursive* non-null JSON
#: subschema (:data:`_NON_NULL_JSON_VALUE_REF` → ``#/$defs/nonNullJsonValue``):
#: a value may be a ``string``/``number``/``boolean``, or an ``object``
#: whose every value recurses the same constraint, or an ``array`` whose
#: every item recurses it — but never ``null`` at *any* depth. Top-level
#: keys absent from ``data`` are kept, keys present are added/overwritten,
#: and an object value replaces the whole stored object (so the op declares
#: ``deletes``). A top-level ``null``
#: would be stored as a field with no value, and a ``null`` nested in a
#: merged object is what Vault's native merge patch (RFC 7396, which the
#: agent-facing contract mirrors) treats as "delete this key". Rejecting
#: ``null`` at every depth (``invalid_params``) keeps the contract the
#: same whichever write path runs. Field deletion, when wanted, goes
#: through ``kv.put`` (wholesale replace) or ``kv.delete`` (version
#: soft-delete), not a surprising side effect of patch.
#:
#: ``$defs``/``$ref`` resolve as a same-document reference: the
#: dispatcher constructs ``Draft202012Validator(parameter_schema)`` with
#: this dict as the root, so ``#/$defs/nonNullJsonValue`` resolves
#: against it without an external registry.
_NON_NULL_JSON_VALUE_REF: dict[str, Any] = {"$ref": "#/$defs/nonNullJsonValue"}

VAULT_KV_PATCH_PARAMETER_SCHEMA: dict[str, Any] = {
    "type": "object",
    "$defs": {
        # A JSON value that contains no ``null`` at any depth: a scalar,
        # an object whose values recurse this same constraint, or an
        # array whose items recurse it, so a ``null`` never reaches Vault,
        # at any depth.
        "nonNullJsonValue": {
            "oneOf": [
                {"type": ["string", "number", "boolean"]},
                {
                    "type": "object",
                    "additionalProperties": _NON_NULL_JSON_VALUE_REF,
                },
                {"type": "array", "items": _NON_NULL_JSON_VALUE_REF},
            ],
        },
    },
    "properties": {
        "mount": _MOUNT_PROPERTY,
        "path": _PATH_PROPERTY,
        "data": {
            "type": "object",
            "minProperties": 1,
            "additionalProperties": _NON_NULL_JSON_VALUE_REF,
            "description": (
                "Fields to merge onto the current version. Unlike "
                "kv.put this is a partial — top-level keys present here are "
                "added or overwritten; top-level keys absent here are kept "
                "from the current version. Values may not be null at any "
                "depth (use kv.put or kv.delete to remove data). The "
                "secret must already exist."
            ),
        },
    },
    "required": ["path", "data"],
    "additionalProperties": False,
}

_VAULT_KV_PATCH_RESPONSE_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "version": {
            "type": ["integer", "null"],
            "description": "The newly written KV v2 version number.",
        },
    },
    "required": ["version"],
}

_VAULT_KV_PATCH_LLM_INSTRUCTIONS: dict[str, Any] = {
    "when_to_use": (
        "Merge one or more fields into an existing KV v2 secret without "
        "supplying the whole body. Mutating — MEHO reads the current "
        "version, merges the supplied top-level fields over it, and writes "
        "the result as a new version (history is kept). Use to set or rotate a "
        "single field ('vault-store patch --field') when you do not have "
        "(or do not want to re-send) the other keys. The secret must "
        "already exist — patching a missing path fails."
    ),
    "parameter_hints": {
        "mount": "Optional. KV v2 mount point; defaults to 'secret'.",
        "path": "Required. The existing secret path under the mount.",
        "data": (
            "Required. The fields to merge. Only these keys are "
            "added/overwritten; every other key on the current version "
            "is carried forward unchanged. A nested object is replaced as "
            "a whole, not merged key by key. Values must not be null at any "
            "depth. To remove a field, use kv.put (full replace) or "
            "kv.delete (version soft-delete)."
        ),
    },
    "output_shape": (
        "On success: {'version': <new int version>}. On failure: a "
        "connector_error OperationResult with extras.exception_class — "
        "patching a non-existent path surfaces as hvac's InvalidPath "
        "class."
    ),
}


async def vault_kv_patch(operator: Operator, target: Any, params: dict[str, Any]) -> dict[str, Any]:
    """Merge fields onto the current version of a KV v2 secret.

    Op-id: ``vault.kv.patch``. Mutating (``op_class=credential_write``,
    ``safety_level=dangerous``, ``requires_approval=True``). Delegates to
    hvac's ``secrets.kv.v2.patch``. hvac 2.4.0 does not send Vault's
    native ``PATCH``; it runs two requests:

    1. ``GET /v1/<mount>/data/<path>`` — the current version. Vault
       authorizes this with ``read`` on the data path. A missing secret
       stops here with ``InvalidPath``; nothing is written. A read that
       returns the secret data notes the caller's login for the audit
       row, also when step 2 fails.
    2. ``POST /v1/<mount>/data/<path>`` with the supplied fields merged
       over the current top-level keys (``dict.update``, so a nested
       object is replaced as a whole) and ``cas`` set to the version read
       in step 1. The secret exists at this point, so Vault authorizes
       the write with ``update`` — never ``create``.

    This is why :data:`VAULT_KV_WRITE_CAPABILITIES` asks for ``read`` +
    ``update`` for this op. Unlike :func:`vault_kv_put` this is a partial
    write — top-level keys absent from ``data`` are kept. The secret must
    already exist; patching a missing path raises (surfaced as a
    structured ``connector_error``). The structural unwrap raises on a
    malformed hvac payload.

    :data:`VAULT_KV_PATCH_PARAMETER_SCHEMA` constrains each ``data`` value
    to a recursive non-null JSON subschema, so a ``null`` anywhere in the
    payload is rejected as ``invalid_params`` before reaching Vault. This
    keeps a ``null`` from removing a key: a ``null`` is what a native merge
    patch (RFC 7396) reads as "delete this key". Only top-level keys are
    merged, so a value that is an object replaces the whole stored object, and
    keys inside it that are not sent are removed (the op declares
    ``deletes``). Removing a field on purpose goes through
    :func:`vault_kv_put` (wholesale replace) or :func:`vault_kv_delete`
    (version soft-delete).
    """
    # Shared mount/path extraction + path-shape pre-flight (#1755).
    mount, path = _extract_mount_and_path("vault.kv.patch", params)
    secret: dict[str, Any] = params["data"]

    # Tenant-scope guard (#1643) — see vault_kv_read. Mutating patch: the
    # platform-path allow-list does NOT apply (read-only only, #1725 M1).
    enforce_tenant_scope(operator, mount=mount, path=path, read_only=False)

    async with vault_client_for_target(operator, target) as client:
        patch_payload = await to_thread_checked(
            _patch_noting_read,
            operator,
            client.secrets.kv.v2,
            path=path,
            secret=secret,
            mount=mount,
        )
        version = patch_payload["data"]["version"]
        return {"version": version}


def _patch_noting_read(
    operator: Operator, kv_v2: Any, *, path: str, secret: dict[str, Any], mount: str
) -> Any:
    """Run hvac's ``patch`` and note the caller's login when its read returns the secret.

    hvac's ``patch`` reads the current version through
    ``self.read_secret_version`` before it writes. The read goes through a
    wrapper on this client's own KV-v2 object, so the login is noted right
    after the read, also when the write after it fails. The client is made
    for this one call, so no other call sees the wrapper.
    """
    plain_read = kv_v2.read_secret_version

    def read_and_note(*args: Any, **kwargs: Any) -> Any:
        payload = plain_read(*args, **kwargs)
        record_caller_kv_read(operator, payload)
        return payload

    kv_v2.read_secret_version = read_and_note
    try:
        return kv_v2.patch(path=path, secret=secret, mount_point=mount)
    finally:
        kv_v2.read_secret_version = plain_read


# ---------------------------------------------------------------------------
# vault.kv.versions — version metadata for a secret
# ---------------------------------------------------------------------------

VAULT_KV_VERSIONS_PARAMETER_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {"mount": _MOUNT_PROPERTY, "path": _PATH_PROPERTY},
    "required": ["path"],
    "additionalProperties": False,
}

_VAULT_KV_VERSIONS_RESPONSE_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "current_version": {
            "type": ["integer", "null"],
            "description": "The latest version number for the secret.",
        },
        "versions": {
            "type": "object",
            "description": (
                "Per-version metadata keyed by version string: "
                "created_time, deletion_time, destroyed."
            ),
        },
    },
    "required": ["versions"],
}

_VAULT_KV_VERSIONS_LLM_INSTRUCTIONS: dict[str, Any] = {
    "when_to_use": (
        "Browse the version history of a KV v2 secret — when each "
        "version was created, which are soft-deleted or destroyed. "
        "Read-only metadata; never returns secret values. Use before a "
        "kv.put with a 'cas' guard, or to find a version to undelete."
    ),
    "parameter_hints": {
        "mount": "Optional. KV v2 mount point; defaults to 'secret'.",
        "path": "Required. The secret path under the mount.",
    },
    "output_shape": (
        "On success: {'current_version': <int|null>, 'versions': "
        "{'<n>': {created_time, deletion_time, destroyed}, ...}}. On "
        "failure: a connector_error OperationResult with "
        "extras.exception_class."
    ),
}


async def vault_kv_versions(
    operator: Operator, target: Any, params: dict[str, Any]
) -> dict[str, Any]:
    """Read the version metadata for a KV v2 secret.

    Op-id: ``vault.kv.versions``. Read-only (``op_class=read``,
    ``safety_level=safe``). Delegates to hvac's
    ``secrets.kv.v2.read_secret_metadata`` (``GET
    /v1/<mount>/metadata/<path>``). Returns only metadata — never the
    secret values — so it is NOT in the ``credential_read`` allowlist.
    """
    # Shared mount/path extraction + path-shape pre-flight (#1755).
    mount, path = _extract_mount_and_path("vault.kv.versions", params)

    # Tenant-scope guard (#1643) — see vault_kv_read. Read-only op.
    enforce_tenant_scope(operator, mount=mount, path=path, read_only=True)

    async with vault_client_for_target(operator, target) as client:
        meta_payload = await to_thread_checked(
            client.secrets.kv.v2.read_secret_metadata,
            path=path,
            mount_point=mount,
        )
        data = meta_payload["data"]
        return {
            "current_version": data.get("current_version"),
            "versions": data["versions"],
        }


# ---------------------------------------------------------------------------
# vault.kv.delete — soft-delete specific versions
# ---------------------------------------------------------------------------

VAULT_KV_DELETE_PARAMETER_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "mount": _MOUNT_PROPERTY,
        "path": _PATH_PROPERTY,
        "versions": {
            "type": "array",
            "items": {"type": "integer", "minimum": 1},
            "minItems": 1,
            "description": (
                "Version numbers to soft-delete. Soft-delete is "
                "reversible via Vault's undelete path; the underlying "
                "data is retained until destroyed."
            ),
        },
    },
    "required": ["path", "versions"],
    "additionalProperties": False,
}

_VAULT_KV_DELETE_RESPONSE_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "deleted_versions": {
            "type": "array",
            "items": {"type": "integer"},
            "description": "Echo of the version numbers that were soft-deleted.",
        },
    },
    "required": ["deleted_versions"],
}

_VAULT_KV_DELETE_LLM_INSTRUCTIONS: dict[str, Any] = {
    "when_to_use": (
        "Soft-delete specific versions of a KV v2 secret. Mutating and "
        "dangerous: Vault marks the versions deleted and stops returning "
        "them from reads. Vault keeps the data until it is destroyed; MEHO "
        "has no operation to undelete it. Use to retire a leaked or stale "
        "version."
    ),
    "parameter_hints": {
        "mount": "Optional. KV v2 mount point; defaults to 'secret'.",
        "path": "Required. The secret path under the mount.",
        "versions": (
            "Required. A non-empty list of version numbers to "
            "soft-delete. This op never deletes 'all versions' — name "
            "each version explicitly."
        ),
    },
    "output_shape": (
        "On success: {'deleted_versions': [<n>, ...]} echoing the "
        "requested versions (Vault returns a 204 with no body). On "
        "failure: a connector_error OperationResult with "
        "extras.exception_class."
    ),
}


async def vault_kv_delete(
    operator: Operator, target: Any, params: dict[str, Any]
) -> dict[str, Any]:
    """Soft-delete specific versions of a KV v2 secret.

    Op-id: ``vault.kv.delete``. Mutating (``op_class=write``,
    ``safety_level=dangerous``). Delegates to hvac's
    ``secrets.kv.v2.delete_secret_versions`` (``POST
    /v1/<mount>/delete/<path>``), which returns a 204 with no body —
    hvac yields a ``requests.Response``, so the handler does not unwrap
    a JSON payload and instead echoes the requested versions for an
    actionable agent-facing result.
    """
    # Shared mount/path extraction + path-shape pre-flight (#1755).
    mount, path = _extract_mount_and_path("vault.kv.delete", params)
    versions: list[int] = list(params["versions"])

    # Tenant-scope guard (#1643) — see vault_kv_read. Mutating delete: the
    # platform-path allow-list does NOT apply (read-only only, #1725 M1).
    enforce_tenant_scope(operator, mount=mount, path=path, read_only=False)

    async with vault_client_for_target(operator, target) as client:
        await to_thread_checked(
            client.secrets.kv.v2.delete_secret_versions,
            path=path,
            versions=versions,
            mount_point=mount,
        )
        return {"deleted_versions": versions}


# ---------------------------------------------------------------------------
# vault.kv.metadata.delete — permanently remove a secret (#3424)
# ---------------------------------------------------------------------------

VAULT_KV_METADATA_DELETE_PARAMETER_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "mount": _MOUNT_PROPERTY,
        "path": {
            "type": "string",
            "minLength": 1,
            "pattern": "\\S",
            "description": (
                "Path of the secret to remove, relative to the mount. Do not "
                "put the mount name in front. Example: to remove "
                "'secret/meho/test/old-token' on the default 'secret' mount, "
                "pass 'meho/test/old-token'. A path that starts with the "
                "mount name ('secret/meho/test/old-token') is rejected."
            ),
        },
    },
    "required": ["path"],
    "additionalProperties": False,
}

_VAULT_KV_METADATA_DELETE_RESPONSE_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "status": {
            "type": "string",
            "enum": ["deleted", "unchanged", "still_present"],
            "description": (
                "'deleted': the secret is gone and a metadata read of the "
                "path now finds nothing. 'unchanged': no secret existed at "
                "the path, so nothing was changed. 'still_present': Vault "
                "accepted the delete, but a metadata read still finds the "
                "secret."
            ),
        },
        "object": {
            "type": "object",
            "description": "The secret this call was about: {kind, mount, path}.",
        },
        "guidance": {
            "type": ["string", "null"],
            "description": "A short next step when status is not 'deleted'.",
        },
    },
    "required": ["status", "object", "guidance"],
}

_VAULT_KV_METADATA_DELETE_LLM_INSTRUCTIONS: dict[str, Any] = {
    "when_to_use": (
        "Permanently remove one KV v2 secret: every version and its "
        "metadata. This cannot be undone. Unlike vault.kv.delete, there is "
        "no undelete. Use it to fully purge a temporary or leaked "
        "credential. It removes only the secret at this exact path; "
        "secrets below it ('<path>/...') are not touched. A second person "
        "must approve every call: run preview_operation first and pass its "
        "preview_hash to call_operation. Safe to run twice: if the path is "
        "already gone, nothing changes and the result says so."
    ),
    "parameter_hints": {
        "mount": "Optional. KV v2 mount point; defaults to 'secret'.",
        "path": (
            "Required. The secret path relative to the mount, without the "
            "mount name. Example: 'meho/test/old-token', not "
            "'secret/meho/test/old-token'."
        ),
    },
    "output_shape": (
        "On success: {'status': 'deleted' | 'unchanged' | 'still_present', "
        "'object': {'kind': 'kv_secret', 'mount': <str>, 'path': <str>}, "
        "'guidance': <str|null>}. 'deleted' is reported only after a "
        "metadata read of the same path finds nothing. Never returns secret "
        "values. On failure: a connector_error OperationResult with "
        "extras.exception_class."
    ),
}


async def _kv_metadata_exists(client: Any, *, mount: str, path: str) -> bool:
    """Return whether Vault has metadata (so a secret) at ``<mount>/metadata/<path>``.

    Vault answers 404 for a path with no secret, which hvac raises as
    ``InvalidPath``. Any other error (for example ``Forbidden``) is raised
    to the dispatcher unchanged. The metadata itself is never returned.
    """
    try:
        await to_thread_checked(
            client.secrets.kv.v2.read_secret_metadata,
            path=path,
            mount_point=mount,
        )
    except hvac.exceptions.InvalidPath:
        return False
    return True


async def vault_kv_metadata_delete(
    operator: Operator, target: Any, params: dict[str, Any]
) -> dict[str, Any]:
    """Permanently remove a KV v2 secret: every version and its metadata.

    Op-id: ``vault.kv.metadata.delete``. ``safety_level=destructive`` and
    ``requires_approval=True``: the removal cannot be undone. Delegates to
    hvac's ``secrets.kv.v2.delete_metadata_and_all_versions``
    (``DELETE /v1/<mount>/metadata/<path>``).

    Vault answers that DELETE with 204 whether or not a secret existed, so
    the handler reads the metadata before and after:

    * no secret before the delete -> ``status="unchanged"``, nothing is sent
      (safe to run twice);
    * no secret after the delete -> ``status="deleted"``;
    * the secret is still there after the delete -> ``status="still_present"``.

    The status names follow the governed teardown deletes
    (``vmware_rest/composites/_teardown.py``). The result names only the
    mount and path; it never carries secret values or the secret's custom
    metadata.
    """
    mount, path = _extract_mount_and_path("vault.kv.metadata.delete", params)

    # Mutating op: the read-only platform-path allow-list does not apply.
    enforce_tenant_scope(operator, mount=mount, path=path, read_only=False)

    secret = {"kind": "kv_secret", "mount": mount, "path": path}
    async with vault_client_for_target(operator, target) as client:
        if not await _kv_metadata_exists(client, mount=mount, path=path):
            return {
                "status": "unchanged",
                "object": secret,
                "guidance": "No secret exists at this path. Nothing was deleted.",
            }
        await to_thread_checked(
            client.secrets.kv.v2.delete_metadata_and_all_versions,
            path=path,
            mount_point=mount,
        )
        if await _kv_metadata_exists(client, mount=mount, path=path):
            return {
                "status": "still_present",
                "object": secret,
                "guidance": (
                    "Vault accepted the delete, but a metadata read still finds "
                    "the secret. Check the path with vault.kv.versions before "
                    "you try again."
                ),
            }
    return {"status": "deleted", "object": secret, "guidance": None}


# ---------------------------------------------------------------------------
# Park-time write-capability preflight (G0.20-T4 #1504)
# ---------------------------------------------------------------------------

#: Vault ACL capabilities each KV-v2 write op needs on the path it
#: authorizes against (rendered per-op by :func:`vault_kv_write_target_path`),
#: keyed by op-id. ``put`` writes a new version with one unconditional
#: ``POST <mount>/data/<path>``: Vault asks for ``create`` when the secret
#: does not exist yet and ``update`` when it does, so the op needs *both*.
#: ``patch`` only ever changes a secret that already exists: hvac reads the
#: current version first (``GET``, needs ``read``; a missing secret stops
#: the op before any write) and then writes the merged data back with a
#: version check (``POST`` to an existing secret, needs ``update``). It
#: never needs ``create`` (#4831), and a role without ``read`` fails at
#: the first step even though it may write (#3897).
#: ``delete`` soft-deletes versions via ``POST <mount>/delete/<path>``, which
#: Vault authorizes with ``update`` on that **delete** path — not the data
#: path (#3274). ``metadata.delete`` (#3424) sends ``DELETE
#: <mount>/metadata/<path>``, which Vault authorizes with ``delete`` on that
#: **metadata** path; the handler also reads the same path before and after
#: the delete, so it needs ``read`` there too. The write policy stanza in
#: ``docs/cross-repo/connector-vault-policy.md`` §6.1 therefore grants
#: ``create``/``read``/``update`` on ``secret/data/…``, ``update`` on
#: ``secret/delete/…`` and ``read``/``delete`` on ``secret/metadata/…`` to
#: cover every op here. A token "passes" the preflight when its capabilities
#: on that path are a superset of the op's requirement.
VAULT_KV_WRITE_CAPABILITIES: dict[str, frozenset[str]] = {
    "vault.kv.put": frozenset({"create", "update"}),
    "vault.kv.patch": frozenset({"read", "update"}),
    "vault.kv.generate": frozenset({"read", "create", "update"}),
    "vault.kv.delete": frozenset({"update"}),
    "vault.kv.metadata.delete": frozenset({"delete", "read"}),
}

#: Path segment each KV-v2 write op authorizes against, when it is not the
#: ``data`` segment ``put`` / ``patch`` use (see :func:`vault_kv_write_target_path`).
_KV_WRITE_AUTH_SEGMENTS: dict[str, str] = {
    "vault.kv.delete": "delete",
    "vault.kv.metadata.delete": "metadata",
}


def vault_kv_write_target_path(op_id: str, params: dict[str, Any]) -> str:
    """Render the Vault path a KV-v2 write op authorizes against.

    KV-v2 splits its API surface by operation, and Vault authorizes each
    against a *different* path prefix:

    * ``vault.kv.put`` / ``vault.kv.patch`` write the value under
      ``<mount>/data/<path>`` (``create`` / ``update`` there for ``put``;
      ``read`` / ``update`` for ``patch``, which reads before it writes).
    * ``vault.kv.delete`` soft-deletes versions via ``POST
      <mount>/delete/<path>`` (hvac's ``delete_secret_versions``), which
      Vault authorizes with ``update`` on that **delete** path — NOT the
      data path (#3274, lab-verified).
    * ``vault.kv.metadata.delete`` sends ``DELETE <mount>/metadata/<path>``
      (hvac's ``delete_metadata_and_all_versions``) and reads the same
      path before and after, so it authorizes on the **metadata** path
      (#3424).

    The preflight probes ``sys/capabilities-self`` on this exact string, so
    it must match the path the real op authorizes against: ``vault.kv.delete``
    renders ``<mount>/delete/<path>``, ``vault.kv.metadata.delete`` renders
    ``<mount>/metadata/<path>`` and every other write renders
    ``<mount>/data/<path>``. Probing the data path for a delete gave a false
    ``will_be_denied`` signal — the very "wasted approval" failure the
    preflight (#1504) exists to prevent.

    Mirrors the ``mount`` / ``path`` defaulting + ``.strip()`` the write
    handlers apply (default mount ``"secret"``; ``path`` is the location
    under the mount, no leading slash). A ``KeyError`` propagates if
    ``path`` is absent — but the dispatcher only reaches the preflight
    after :func:`~meho_backplane.operations.dispatcher.validate_params`
    has confirmed ``path`` is present, so the key is always set here.
    """
    mount = str(params.get("mount", _DEFAULT_KV_MOUNT)).strip()
    path = str(params["path"]).strip().lstrip("/")
    segment = _KV_WRITE_AUTH_SEGMENTS.get(op_id, "data")
    return f"{mount}/{segment}/{path}"


def _capabilities_grant_write(granted: list[str], required: frozenset[str]) -> bool:
    """Decide whether *granted* Vault capabilities satisfy *required*.

    Vault's ``root`` pseudo-capability (held by a root-class token)
    authorizes everything, so its presence is a pass regardless of the
    fine-grained list. The ``deny`` capability explicitly revokes access
    even when paired with grants — an explicit ``deny`` on the path wins,
    so it forces a fail. Otherwise the token passes only when every
    required capability is present in the grant.
    """
    granted_set = set(granted)
    if "deny" in granted_set:
        return False
    if "root" in granted_set:
        return True
    return required.issubset(granted_set)


async def vault_capability_preflight(
    operator: Operator,
    op_id: str,
    auth_path: str,
    required: frozenset[str],
    target: Any = None,
    *,
    report_probe_failure: bool = False,
) -> dict[str, Any] | None:
    """Ask Vault (``sys/capabilities-self``) whether a write on *auth_path* will be denied.

    The shared probe behind :func:`vault_kv_write_capability_preflight`
    and the token-role write preflight
    (:mod:`meho_backplane.connectors.vault.ops_token_role`). It logs in
    the way the real write does -- through
    :func:`~meho_backplane.connectors.vault.target_auth.vault_client_for_target`,
    under the target's Vault role -- and compares the capabilities Vault
    reports on *auth_path* against *required*. The answer holds only
    capability names, never a secret value.

    Returns ``None`` when the probe itself fails (fail-soft: a missing
    check must never block the park). ``report_probe_failure=True``
    turns that failure into an explicit ``will_be_denied`` block with a
    ``probe_failed:<ExceptionClass>`` reason instead.
    """
    return await vault_capabilities_preflight(
        operator,
        op_id,
        [(auth_path, required)],
        target,
        report_probe_failure=report_probe_failure,
    )


async def vault_capabilities_preflight(
    operator: Operator,
    op_id: str,
    checks: list[tuple[str, frozenset[str]]],
    target: Any = None,
    *,
    report_probe_failure: bool = False,
) -> dict[str, Any] | None:
    """Ask Vault, in one ``sys/capabilities-self`` call, whether any of *checks* will be denied.

    *checks* holds ``(auth_path, required)`` pairs. Returns the block for the
    first path Vault would deny, else the block for the last path. When more
    than one path was probed, the block also carries ``checked_paths``, the
    number of paths probed. The same fail-soft rule as
    :func:`vault_capability_preflight` applies: ``None`` when the probe
    itself fails, unless ``report_probe_failure=True``.
    """
    paths = [auth_path for auth_path, _ in checks]
    try:
        async with vault_client_for_target(operator, target) as client:
            response = await to_thread_checked(client.sys.get_capabilities, paths=paths)
    except Exception as exc:
        # Fail-soft: the park is the safety-relevant action; a probe that
        # cannot reach Vault (or whose role login transiently fails) must
        # not block it. The reviewer falls back to the identifier-only
        # default and the post-approval write surfaces any real denial.
        import structlog as _structlog

        _structlog.get_logger(__name__).warning(
            "vault_capability_preflight_failed",
            exc_info=None if has_store_detail(exc) else exc,
            op_id=op_id,
            path=paths[0],
            operator_sub=operator.sub,
            error_class=type(exc).__name__,
            store_status=store_status(exc),
            store_request_id=store_request_id(exc),
            store_text=store_text_for_log(exc),
        )
        if not report_probe_failure:
            return None
        return {
            "check": "vault.capabilities-self",
            "path": paths[0],
            "required": sorted(checks[0][1]),
            "granted": [],
            "will_be_denied": True,
            "reason": f"probe_failed:{type(exc).__name__}",
            "principal_sub": operator.sub,
        }

    result: dict[str, Any] = {}
    for auth_path, required in checks:
        # ``sys/capabilities-self`` returns the per-path capability list under
        # the path key, with a top-level ``capabilities`` mirror for a single
        # path. Prefer the path key; fall back to the mirror.
        granted_raw = response.get(auth_path)
        if granted_raw is None and len(paths) == 1:
            granted_raw = response.get("capabilities")
        granted = [str(c) for c in granted_raw] if isinstance(granted_raw, list) else []
        result = {
            "check": "vault.capabilities-self",
            "path": auth_path,
            "required": sorted(required),
            "granted": sorted(granted),
            "will_be_denied": not _capabilities_grant_write(granted, required),
            "principal_sub": operator.sub,
        }
        if result["will_be_denied"]:
            break
    if len(checks) > 1:
        result["checked_paths"] = len(checks)
    return result


async def vault_kv_write_capability_preflight(
    operator: Operator,
    op_id: str,
    params: dict[str, Any],
    target: Any = None,
    *,
    report_probe_failure: bool = False,
) -> dict[str, Any] | None:
    """Check, via ``sys/capabilities-self``, whether a KV-v2 write will be denied.

    G0.20-T4 (#1504). Called at approval-park time (the dispatcher's
    :func:`~meho_backplane.operations.dispatcher._handle_needs_approval`)
    so a write Vault would reject surfaces a clear "this write will be
    denied" on the approval row instead of failing only *after* a human
    has spent a four-eyes review approving it.

    The probe logs in exactly as the real write does — via
    :func:`~meho_backplane.connectors.vault.target_auth.vault_client_for_target`,
    under the same per-target role the write will use (#3274: the
    dispatch ``target``'s ``extras["vault_role"]``, or the settings-global
    ``meho-mcp`` role when the target names none) — and issues ``POST
    sys/capabilities-self`` on the op's authorization path so the
    ``will_be_denied`` banner reflects the exact role + path that will
    execute. ``sys/capabilities-self`` returns only the *capability names*
    the calling token holds on the path (``["create", "update"]`` /
    ``["read"]`` / ``["deny"]``) — **never any secret material** — so it
    sidesteps the credential-class preview-suppression rule that bars a
    value-revealing dry-run for a credential write.

    Identity caveat (documented, not enforced here): this probe runs
    under the **dispatching** operator's token, but an approved
    re-dispatch executes under the **reviewing** operator's token
    (:func:`~meho_backplane.operations.approval_queue.resume_dispatch_after_approval`).
    The two usually share the ``meho-mcp`` role policy, so the
    dispatcher's answer is the right early signal; the reviewer must
    nonetheless carry the same write grant. The result dict names the
    probed ``principal_sub`` so the caveat is auditable on the row.

    Returns ``None`` (no preflight result — caller stores the
    identifier-only / builder default) when *op_id* is not a KV-v2 write,
    or — **fail-soft** — when the probe itself errors (Vault unreachable,
    role login fault, malformed response): a missing preflight must never
    block the park, exactly as the ``proposed_effect`` builder hook
    degrades. On success returns a redaction-safe summary:

    ``{"check": "vault.capabilities-self", "path": <auth-path>,
    "required": [...], "granted": [...], "will_be_denied": bool,
    "principal_sub": <dispatching-operator-sub>}`` — where ``<auth-path>``
    is ``<mount>/delete/<path>`` for ``vault.kv.delete``,
    ``<mount>/metadata/<path>`` for ``vault.kv.metadata.delete`` (#3424) and
    ``<mount>/data/<path>`` for ``put`` / ``patch`` (#3274).

    ``report_probe_failure=True`` (a caller-named-target seam, #3895)
    replaces the fail-soft ``None`` with an explicit block --
    ``will_be_denied: True``, ``reason: "probe_failed:<ExceptionClass>"`` --
    so a role that refuses the login (the likeliest misconfiguration of a
    caller-chosen target) is visible on the park card rather than
    indistinguishable from "no preflight".
    """
    required = VAULT_KV_WRITE_CAPABILITIES.get(op_id)
    if required is None:
        return None
    return await vault_capability_preflight(
        operator,
        op_id,
        vault_kv_write_target_path(op_id, params),
        required,
        target,
        report_probe_failure=report_probe_failure,
    )


#: Per-op registration specs for the KV-v2 group. One dict per op
#: carrying only the fields that vary between ops; the invariant
#: coordinates (``product`` / ``version`` / ``impl_id`` / ``group_key``)
#: and the caller-supplied ``embedding_service`` are applied uniformly
#: by :func:`register_vault_typed_operations`. Keeping this as data
#: rather than five near-identical call blocks keeps the registrar
#: short and makes the sys/auth groups (sibling Tasks) a one-row
#: append rather than another copy-pasted block.
_KV_OP_SPECS: tuple[dict[str, Any], ...] = (
    {
        "op_id": "vault.kv.read",
        "effect": "read",
        "deletes": False,
        "cannot_be_undone": False,
        "runs_caller_code": False,
        "turns_off_safeguard": False,
        "interrupts_service": False,
        "credential": "read",
        "changes_rights": False,
        "caller_address": False,
        "handler": vault_kv_read,
        "summary": "Read a single KV v2 secret from HashiCorp Vault.",
        "description": (
            "Reads the secret at the supplied KV v2 path via the operator's "
            "OIDC-forwarded JWT. Returns the key names of the secret plus "
            "the KV v2 metadata version; by default every value is hidden as "
            "[REDACTED:secret_value]. " + _KV_READ_REVEAL_TEXT + " Read-only — never "
            "mutates the secret store. Login-side failures (Vault unreachable, role "
            "denied) raise VaultClientError subclasses; read-side "
            "failures (KV miss, malformed payload, hvac raise) raise "
            "the underlying exception. Either failure mode lands as a "
            "connector_error OperationResult from the dispatcher with "
            "extras.exception_class naming the failure class."
        ),
        "parameter_schema": VAULT_KV_READ_PARAMETER_SCHEMA,
        "response_schema": _VAULT_KV_READ_RESPONSE_SCHEMA,
        "tags": ["read-only", "secret-read"],
        "safety_level": "dangerous",
        "requires_approval": True,
        "llm_instructions": _VAULT_KV_READ_LLM_INSTRUCTIONS,
    },
    {
        "op_id": "vault.kv.list",
        "effect": "read",
        "deletes": False,
        "cannot_be_undone": False,
        "runs_caller_code": False,
        "turns_off_safeguard": False,
        "interrupts_service": False,
        "credential": "none",
        "changes_rights": False,
        "caller_address": False,
        "handler": vault_kv_list,
        "summary": "List key names at a KV v2 folder path.",
        "description": (
            "Lists the key names directly beneath a KV v2 folder path "
            "via the operator's OIDC-forwarded JWT. Read-only — never "
            "returns secret values (Vault's list endpoint exposes only "
            "names). Classified credential_read per decision #3: the G6 "
            "broadcast publisher emits aggregate-only for this op-id "
            "because key names can leak structure. Failures land as a "
            "connector_error OperationResult with "
            "extras.exception_class naming the failure class."
        ),
        "parameter_schema": VAULT_KV_LIST_PARAMETER_SCHEMA,
        "response_schema": _VAULT_KV_LIST_RESPONSE_SCHEMA,
        "tags": ["read-only", "credential-read"],
        "safety_level": "safe",
        "requires_approval": False,
        "llm_instructions": _VAULT_KV_LIST_LLM_INSTRUCTIONS,
    },
    {
        "op_id": "vault.kv.put",
        "effect": "change",
        "deletes": True,
        "cannot_be_undone": True,
        "runs_caller_code": False,
        "turns_off_safeguard": False,
        "interrupts_service": False,
        "credential": "write",
        "changes_rights": False,
        "caller_address": False,
        "handler": vault_kv_put,
        "summary": "Write a new version of a KV v2 secret.",
        "description": (
            "Writes a new version of the secret at the supplied KV v2 "
            "path via the operator's OIDC-forwarded JWT. Mutating — KV "
            "v2 keeps version history; the write replaces the latest "
            "version wholesale (no merge). Optional Check-And-Set guard "
            "('cas'). The production-path "
            "approval gate routes humans to the approval queue "
            "(G11.7-T1 #1401). Failures land as a connector_error "
            "OperationResult with extras.exception_class naming the "
            "failure class."
        ),
        "parameter_schema": VAULT_KV_PUT_PARAMETER_SCHEMA,
        "response_schema": _VAULT_KV_PUT_RESPONSE_SCHEMA,
        "hard_to_undo": "overwrites",
        "tags": ["write", "secret-write"],
        "safety_level": "dangerous",
        "requires_approval": True,
        "llm_instructions": _VAULT_KV_PUT_LLM_INSTRUCTIONS,
    },
    {
        "op_id": "vault.kv.patch",
        "effect": "change",
        "deletes": True,
        "cannot_be_undone": True,
        "runs_caller_code": False,
        "turns_off_safeguard": False,
        "interrupts_service": False,
        "credential": "write",
        "changes_rights": False,
        "caller_address": False,
        "handler": vault_kv_patch,
        "summary": "Merge fields onto the current version of a KV v2 secret.",
        "description": (
            "Merges the supplied fields onto the current version of the "
            "secret at the KV v2 path via the operator's OIDC-forwarded "
            "JWT, writing the result as a new version. Mutating partial "
            "write — top-level keys absent from the request are kept (unlike "
            "kv.put, which replaces wholesale). The secret must already "
            "exist. requires_approval=True routes "
            "humans to the approval queue (G11.7-T1 #1401). Failures "
            "land as a connector_error OperationResult with "
            "extras.exception_class naming the failure class."
        ),
        "parameter_schema": VAULT_KV_PATCH_PARAMETER_SCHEMA,
        "response_schema": _VAULT_KV_PATCH_RESPONSE_SCHEMA,
        "hard_to_undo": "overwrites",
        "tags": ["write", "secret-write"],
        "safety_level": "dangerous",
        "requires_approval": True,
        "llm_instructions": _VAULT_KV_PATCH_LLM_INSTRUCTIONS,
    },
    {
        "op_id": "vault.kv.versions",
        "effect": "read",
        "deletes": False,
        "cannot_be_undone": False,
        "runs_caller_code": False,
        "turns_off_safeguard": False,
        "interrupts_service": False,
        "credential": "none",
        "changes_rights": False,
        "caller_address": False,
        "handler": vault_kv_versions,
        "summary": "Read the version metadata for a KV v2 secret.",
        "description": (
            "Reads the version history metadata for a KV v2 secret via "
            "the operator's OIDC-forwarded JWT — current version plus "
            "per-version created/deletion/destroyed timestamps. "
            "Read-only metadata browse; never returns secret values, so "
            "NOT classified credential_read. Failures land as a "
            "connector_error OperationResult with "
            "extras.exception_class naming the failure class."
        ),
        "parameter_schema": VAULT_KV_VERSIONS_PARAMETER_SCHEMA,
        "response_schema": _VAULT_KV_VERSIONS_RESPONSE_SCHEMA,
        "tags": ["read-only", "metadata"],
        "safety_level": "safe",
        "requires_approval": False,
        "llm_instructions": _VAULT_KV_VERSIONS_LLM_INSTRUCTIONS,
    },
    {
        "op_id": "vault.kv.delete",
        "effect": "change",
        "deletes": True,
        "cannot_be_undone": True,
        "runs_caller_code": False,
        "turns_off_safeguard": False,
        "interrupts_service": False,
        "credential": "none",
        "changes_rights": False,
        "caller_address": False,
        "handler": vault_kv_delete,
        "summary": "Soft-delete specific versions of a KV v2 secret.",
        "description": (
            "Soft-deletes the named versions of a KV v2 secret via the "
            "operator's OIDC-forwarded JWT. Vault marks the versions "
            "deleted and stops returning them from reads. Vault keeps the "
            "data; MEHO has no operation to undelete it. "
            "safety_level=dangerous; requires_approval=True "
            "routes humans to the approval queue (G11.7-T1 #1401). "
            "Failures land as a connector_error OperationResult with "
            "extras.exception_class naming the failure class."
        ),
        "parameter_schema": VAULT_KV_DELETE_PARAMETER_SCHEMA,
        "response_schema": _VAULT_KV_DELETE_RESPONSE_SCHEMA,
        "hard_to_undo": "deletes",
        "tags": ["write", "destructive", "reversible"],
        "safety_level": "dangerous",
        "requires_approval": True,
        "llm_instructions": _VAULT_KV_DELETE_LLM_INSTRUCTIONS,
    },
    {
        "op_id": "vault.kv.metadata.delete",
        "effect": "change",
        "deletes": True,
        "cannot_be_undone": True,
        "runs_caller_code": False,
        "turns_off_safeguard": False,
        "interrupts_service": False,
        "credential": "none",
        "changes_rights": False,
        "caller_address": False,
        "handler": vault_kv_metadata_delete,
        "summary": "Permanently remove a KV v2 secret: every version and its metadata.",
        "description": (
            "Permanently removes the secret at the KV v2 path: every version "
            "and its metadata (DELETE /v1/<mount>/metadata/<path>). This "
            "cannot be undone; use vault.kv.delete for a soft delete. Only "
            "the secret at this exact path is removed, not the "
            "secrets below it. safety_level=destructive and "
            "requires_approval=True: a second person must approve every "
            "call, and the call needs the preview_hash of a prior "
            "preview_operation. The approver sees the mount and path only, "
            "never a secret value. Reads the metadata before and after the "
            "delete: an already-missing path returns status 'unchanged' and "
            "sends nothing; 'deleted' is returned only when the read after "
            "the delete finds nothing. Failures land as a connector_error "
            "OperationResult with extras.exception_class naming the failure "
            "class."
        ),
        "parameter_schema": VAULT_KV_METADATA_DELETE_PARAMETER_SCHEMA,
        "response_schema": _VAULT_KV_METADATA_DELETE_RESPONSE_SCHEMA,
        "hard_to_undo": "deletes",
        "tags": ["write", "delete", "destructive", "irreversible"],
        "safety_level": "destructive",
        "requires_approval": True,
        "llm_instructions": _VAULT_KV_METADATA_DELETE_LLM_INSTRUCTIONS,
    },
)


async def register_vault_typed_operations(
    *,
    embedding_service: EmbeddingService | None = None,
) -> None:
    """Upsert every Vault typed op into ``endpoint_descriptor``.

    Called once per process from the FastAPI lifespan after the
    connector registry is populated (see
    :func:`~meho_backplane.operations.typed_register.run_typed_op_registrars`).
    The helper is idempotent: a second call with the same args is a
    no-op for the embedding pipeline (the body-hash skip path in
    :func:`~meho_backplane.operations.typed_register.register_typed_operation`).

    Test seam: the ``embedding_service`` parameter lets test fixtures
    inject a stub so the chassis tests (``test_connectors_vault.py``,
    ``test_api_v1_health.py``) don't have to load the ONNX model.
    Production callers leave it ``None`` and the helper resolves the
    process-wide singleton via the ``register_typed_operation`` body.

    Scope: G3.3-T1 registers the full KV-v2 group — ``vault.kv.read``,
    ``vault.kv.list``, ``vault.kv.put``, ``vault.kv.patch``,
    ``vault.kv.versions``, ``vault.kv.delete`` (``vault.kv.patch`` added
    by G3.15-T1 #1409). The identity-read group (Task #547,
    ``vault.auth.userpass.list/read`` / ``vault.auth.approle.list/read``)
    is registered from its own module via the
    :func:`~meho_backplane.connectors.vault.ops_auth.register_vault_auth_operations`
    call at the end of this function; the ``sys`` read group (Task
    #546) ships its own lifespan registrar (see ``__init__.py``).
    Keeping each group's registrations in its own module keeps the
    surfaces independently reviewable; no further substrate changes
    are needed.

    ``requires_approval`` for the mutating ops (``kv.put`` /
    ``kv.patch`` / ``kv.delete`` / ``kv.metadata.delete``) is registered
    ``True`` (G3.15-T1 #1409). It became meaningful once G11.7-T1 (#1401)
    routed human principals hitting a ``requires_approval`` op to the
    approval queue instead of hard-denying — so the gate parks the write
    for review rather than blocking the operator. The read ops
    (``kv.read`` / ``kv.list`` / ``kv.versions``) omit the key and default
    ``False``. ``safety_level`` (``dangerous`` for ``kv.put`` /
    ``kv.patch``, ``dangerous`` for ``kv.delete``, ``destructive`` for
    the permanent ``kv.metadata.delete``, #3424) is the orthogonal posture
    signal.
    """
    # Curated by T4b (#732); surfaced verbatim by
    # ``list_operation_groups``. Differentiates the KV-v2 read/write
    # surface from the sibling ``auth`` (identity inspection) and
    # ``sys`` (diagnostics) groups so the agent routes secret-CRUD
    # questions here.
    kv_when_to_use = (
        "Use for HashiCorp Vault KV-v2 secret CRUD: read a secret, "
        "write a new version, list child paths under a folder, "
        "enumerate version history, soft-delete a version, soft-delete "
        "many secrets under a folder with one approval, permanently "
        "remove a whole secret, or check that copies of one secret hold "
        "the same value without showing it. The right "
        "group when the question names a specific secret path "
        "(``kubeconfig/<cluster>``, ``oidc/clients/<id>``, etc.) and "
        "the operator wants the value, the existence, or the "
        "version trail. Pair with the 'auth' group when 'can this "
        "identity reach that path?' precedes the actual read, and "
        "with the 'sys' group when the question is 'which KV "
        "mountpoint is this secret stored at?' rather than the "
        "value itself."
    )
    # Lazy import: kv_compare imports this module's shared schema
    # fragments, so a top-level import here would be circular.
    from meho_backplane.connectors.vault.kv_compare import KV_COMPARE_OP_SPEC

    for spec in (*_KV_OP_SPECS, KV_COMPARE_OP_SPEC):
        # Every spec states ``safety_level`` and ``requires_approval``. The
        # mutating KV ops (put / patch / delete) set it True so the
        # dispatcher routes human principals to the approval queue rather
        # than executing the write inline (G3.15-T1 #1409).
        await register_typed_operation(
            product="vault",
            version="1.x",
            impl_id="vault",
            group_key="kv",
            when_to_use=kv_when_to_use,
            embedding_service=embedding_service,
            **spec,
        )
    # Identity-read group (Task #547) -- registered from its own
    # module so the auth surface stays independently reviewable while
    # the package keeps a single lifespan-driven registrar entry.
    # The folder delete (one approval for many secrets) lives in its own
    # module; imported here because that module imports from this one.
    from meho_backplane.connectors.vault.ops_kv_folder import (
        register_vault_kv_folder_operations,
    )
    from meho_backplane.connectors.vault.ops_kv_generate import (
        register_vault_kv_generate_operation,
    )
    from meho_backplane.connectors.vault.ops_kv_read_hidden import (
        register_vault_kv_read_hidden_operation,
    )

    await register_vault_kv_folder_operations(
        when_to_use=kv_when_to_use, embedding_service=embedding_service
    )
    await register_vault_kv_generate_operation(
        when_to_use=kv_when_to_use, embedding_service=embedding_service
    )
    await register_vault_kv_read_hidden_operation(
        when_to_use=kv_when_to_use, embedding_service=embedding_service
    )
    await register_vault_auth_operations(embedding_service=embedding_service)
    # Auth credential-lifecycle write group (G3.15-T3 #1411) -- the
    # userpass/approle write half (create/update/delete + secret-id
    # mint), all requires_approval=True with request/response secret
    # redaction at the classification layer. Its own module, same
    # single-registrar-entry discipline as the read group above.
    await register_vault_auth_write_operations(embedding_service=embedding_service)
    await register_vault_userpass_lifecycle_operations(embedding_service=embedding_service)


def _kv_read_sentence(params: Mapping[str, Any]) -> str:
    return (
        f"MEHO reads the KV secret {params.get('path')!r} on the Vault mount "
        f"{params.get('mount')!r}. It changes nothing in Vault."
    )


# The approver sees which secret the call reads (the card shows no value).
register_effect_sentence(
    "vault.kv.read", _kv_read_sentence, defaults=lambda _params: {"mount": _DEFAULT_KV_MOUNT}
)
