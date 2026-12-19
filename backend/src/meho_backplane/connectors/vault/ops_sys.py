# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Vault ``sys`` op group — typed handlers + ``endpoint_descriptor``
registration helper.

Op-id namespace: ``vault.sys.<verb>``. The group spans the read-only
diagnostics surface the consumer's wrappers exercise daily plus the
ACL-policy CRUD surface (G3.15-T2 #1410, defined in
:mod:`meho_backplane.connectors.vault.ops_sys_policy` and registered here):

* ``vault.sys.health`` — cluster health (``GET /v1/sys/health``).
* ``vault.sys.seal_status`` — seal state (``GET /v1/sys/seal-status``).
* ``vault.sys.ha_status`` — every cluster node (``GET /v1/sys/ha-status``;
  defined in :mod:`meho_backplane.connectors.vault.ops_sys_cluster`).
* ``vault.sys.raft.autopilot_state`` — every raft server with its health
  (``GET /v1/sys/storage/raft/autopilot/state``; same module).
* ``vault.sys.mounts.list`` — enabled secret backends (``GET /v1/sys/mounts``).
* ``vault.sys.auth.list`` — enabled auth backends (``GET /v1/sys/auth``).
* ``vault.sys.policy.read`` — one ACL policy body (``GET /v1/sys/policy/<name>``).
* ``vault.sys.policy.list`` — configured policy names (``GET /v1/sys/policy``).
* ``vault.sys.policy.write`` — create/replace an ACL policy
  (``PUT /v1/sys/policy/<name>``).
* ``vault.sys.policy.delete`` — remove an ACL policy
  (``DELETE /v1/sys/policy/<name>``).

The six diagnostics ops are ``safety_level='safe'`` /
``requires_approval=False`` and classify as ``op_class='read'`` via
:func:`~meho_backplane.broadcast.events.classify_op` (the ``.health`` /
``.seal_status`` suffixes are in that classifier's read-suffix tuple so
they broadcast at the same sensitivity as ``.list`` / ``.get`` ops —
there is no secret content in any of these payloads). The two policy
reads (``policy.read`` / ``policy.list``) are likewise ``safe`` /
``requires_approval=False``; ``policy.list`` ends in ``.list`` so it
classifies ``read``, while ``policy.read`` classifies ``other`` (its
only param is the policy name — ``.read`` is deliberately absent from
the read-suffix tuple, mirroring the ``vault.auth.*.read`` precedent
that broadcasts auth-config reads as ``other``). ``vault.sys.policy.write``
/ ``vault.sys.policy.delete`` are mutating: ``safety_level='dangerous'``
with ``requires_approval=True`` (a bad HCL body can lock everyone out or
silently widen access — the highest-blast-radius Vault mutation, so the
G11.7 approval gate parks a dispatch before the handler runs). They
classify as ``op_class='write'`` (the ``.write`` suffix was added to the
classifier's write-suffix tuple so ``policy.write`` redacts its HCL body
rather than broadcasting it as an ``other``-class full-detail event).
Other ``sys`` writes (unseal, mount/unmount bootstrap) remain out of
scope here (T5).

Handler shape mirrors :mod:`meho_backplane.connectors.vault.ops`: each
handler is a module-level ``async def`` typed op. Handlers that forward
the operator JWT to Vault (``seal_status`` / ``mounts.list`` /
``auth.list``) take ``(operator, target, params)`` and read the
request-scoped token from ``operator.raw_jwt`` (G0.8-T3 #629);
``vault.sys.health`` hits Vault's *unauthenticated* ``/v1/sys/health``
and keeps the ``(target, params)`` shape (no operator needed). The
dispatcher's :func:`~meho_backplane.operations._branches.dispatch_typed`
introspects each signature independently and threads ``operator`` only
when the handler names it. The dispatcher validates ``params`` against
the registered ``parameter_schema`` before invoking; the handler's only
job is the Vault HTTP call plus the success-payload shape. Handlers **raise** on
failure; the dispatcher's ``connector_error`` branch turns the raised
exception into a structured :class:`OperationResult` with the exception
class name in ``extras["exception_class"]`` — so an unreachable or
sealed Vault never surfaces a raw traceback to the agent (DoD:
structured dispatcher errors).

``vault.sys.health`` is **not** a second copy of the probe-path health
check. It reuses the exact same three seams the
:class:`~meho_backplane.connectors.vault.connector.VaultConnector`
``probe`` / ``fingerprint`` methods use —
:func:`~meho_backplane.auth.vault._build_client` (unauthenticated
client, settings-driven address/namespace/timeout),
:func:`~meho_backplane.auth.vault._to_thread_read_health` (the
off-event-loop ``GET /v1/sys/health`` call), and
:func:`~meho_backplane.auth.vault._classify_health_response` (the
200/429/472/473/501/503 → ``(ok, detail)`` contract). Sharing those
helpers means the op and the readiness probe cannot drift: a change to
Vault's health contract is fixed in one place. The ``_auth_vault``
module reference (not a ``from ... import`` of the helpers) is used so
the existing test seam — ``monkeypatch.setattr(vault_module,
"_build_client", fake)`` — applies transparently here too.

The three authenticated ops (``seal_status`` is unauthenticated on
Vault's side, but routing it through the operator client keeps the
audit attribution uniform and costs one extra OIDC login) forward the
operator's JWT, under the target's ``vault_role`` / ``vault_mount`` when
it names them, via
:func:`~meho_backplane.connectors.vault.target_auth.vault_client_for_target`, exactly
like ``vault.kv.read``. Their hvac calls are wrapped in
:func:`asyncio.to_thread` because hvac is synchronous (``requests``-
based) and FastAPI does not auto-offload blocking I/O inside an
``async def``.
"""

from __future__ import annotations

from typing import Any

import meho_backplane.auth.vault as _auth_vault
from meho_backplane.auth.operator import Operator
from meho_backplane.auth.send_check import to_thread_checked
from meho_backplane.connectors.vault.ops_sys_bootstrap import (
    VAULT_SYS_AUTH_ENABLE_LLM_INSTRUCTIONS,
    VAULT_SYS_AUTH_ENABLE_PARAMETER_SCHEMA,
    VAULT_SYS_AUTH_ENABLE_RESPONSE_SCHEMA,
    VAULT_SYS_AUTH_TUNE_LLM_INSTRUCTIONS,
    VAULT_SYS_AUTH_TUNE_PARAMETER_SCHEMA,
    VAULT_SYS_AUTH_TUNE_RESPONSE_SCHEMA,
    VAULT_SYS_MOUNTS_ENABLE_LLM_INSTRUCTIONS,
    VAULT_SYS_MOUNTS_ENABLE_PARAMETER_SCHEMA,
    VAULT_SYS_MOUNTS_ENABLE_RESPONSE_SCHEMA,
    VAULT_SYS_MOUNTS_TUNE_LLM_INSTRUCTIONS,
    VAULT_SYS_MOUNTS_TUNE_PARAMETER_SCHEMA,
    VAULT_SYS_MOUNTS_TUNE_RESPONSE_SCHEMA,
    vault_sys_auth_enable,
    vault_sys_auth_tune,
    vault_sys_mounts_enable,
    vault_sys_mounts_tune,
)
from meho_backplane.connectors.vault.ops_sys_cluster import (
    VAULT_SYS_CLUSTER_PARAMETER_SCHEMA,
    VAULT_SYS_HA_STATUS_LLM_INSTRUCTIONS,
    VAULT_SYS_HA_STATUS_RESPONSE_SCHEMA,
    VAULT_SYS_RAFT_AUTOPILOT_STATE_LLM_INSTRUCTIONS,
    VAULT_SYS_RAFT_AUTOPILOT_STATE_RESPONSE_SCHEMA,
    vault_sys_ha_status,
    vault_sys_raft_autopilot_state,
)
from meho_backplane.connectors.vault.ops_sys_policy import (
    VAULT_SYS_POLICY_DELETE_LLM_INSTRUCTIONS,
    VAULT_SYS_POLICY_DELETE_PARAMETER_SCHEMA,
    VAULT_SYS_POLICY_DELETE_RESPONSE_SCHEMA,
    VAULT_SYS_POLICY_LIST_LLM_INSTRUCTIONS,
    VAULT_SYS_POLICY_LIST_PARAMETER_SCHEMA,
    VAULT_SYS_POLICY_LIST_RESPONSE_SCHEMA,
    VAULT_SYS_POLICY_READ_LLM_INSTRUCTIONS,
    VAULT_SYS_POLICY_READ_PARAMETER_SCHEMA,
    VAULT_SYS_POLICY_READ_RESPONSE_SCHEMA,
    VAULT_SYS_POLICY_WRITE_LLM_INSTRUCTIONS,
    VAULT_SYS_POLICY_WRITE_PARAMETER_SCHEMA,
    VAULT_SYS_POLICY_WRITE_RESPONSE_SCHEMA,
    vault_sys_policy_delete,
    vault_sys_policy_list,
    vault_sys_policy_read,
    vault_sys_policy_write,
)
from meho_backplane.connectors.vault.target_auth import vault_client_for_target
from meho_backplane.operations.typed_register import register_typed_operation
from meho_backplane.retrieval.embedding import EmbeddingService
from meho_backplane.settings import get_settings

__all__ = [
    "register_vault_sys_typed_operations",
    "vault_sys_auth_enable",
    "vault_sys_auth_list",
    "vault_sys_auth_tune",
    "vault_sys_ha_status",
    "vault_sys_health",
    "vault_sys_mounts_enable",
    "vault_sys_mounts_list",
    "vault_sys_mounts_tune",
    "vault_sys_policy_delete",
    "vault_sys_policy_list",
    "vault_sys_policy_read",
    "vault_sys_policy_write",
    "vault_sys_raft_autopilot_state",
    "vault_sys_seal_status",
]


#: Shared empty-parameter schema. None of the six sys read ops take a
#: parameter — they each return a fixed cluster-wide view. ``additional
#: Properties=False`` rejects a stray key (e.g. a typo'd ``{"mount":
#: ...}``) with a clear dispatcher-side validation error rather than
#: silently ignoring it.
_NO_PARAMS_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {},
    "additionalProperties": False,
}


_VAULT_SYS_HEALTH_RESPONSE_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "ok": {
            "type": "boolean",
            "description": (
                "True when Vault is serving requests (HTTP 200/429/472/473); "
                "False when sealed or uninitialized."
            ),
        },
        "detail": {
            "type": "string",
            "description": (
                "Structured reason string ('sealed=False', 'sealed', "
                "'uninitialized', 'http_429', ...). Never echoes Vault's "
                "URL or namespace."
            ),
        },
        "version": {
            "type": ["string", "null"],
            "description": (
                "Vault server version from the health payload, or null on a non-200 response."
            ),
        },
        "cluster_name": {
            "type": ["string", "null"],
            "description": "Cluster name from the health payload, or null when absent.",
        },
        "sealed": {
            "type": ["boolean", "null"],
            "description": "Seal flag from the health payload, or null on a non-200 response.",
        },
        "initialized": {
            "type": ["boolean", "null"],
            "description": (
                "Initialized flag from the health payload, or null on a non-200 response."
            ),
        },
    },
    "required": ["ok", "detail"],
}


_VAULT_SYS_SEAL_STATUS_RESPONSE_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "type": {"type": "string", "description": "Seal type, e.g. 'shamir'."},
        "initialized": {"type": "boolean"},
        "sealed": {"type": "boolean"},
        "t": {"type": "integer", "description": "Unseal threshold."},
        "n": {"type": "integer", "description": "Total key shares."},
        "progress": {"type": "integer", "description": "Unseal-key submission progress."},
        "version": {"type": "string"},
        "build_date": {"type": ["string", "null"]},
        "migration": {"type": ["boolean", "null"]},
        "cluster_name": {"type": ["string", "null"]},
        "cluster_id": {"type": ["string", "null"]},
        "recovery_seal": {"type": ["boolean", "null"]},
        "storage_type": {"type": ["string", "null"]},
    },
    "required": ["sealed", "initialized"],
}


_VAULT_SYS_MOUNTS_LIST_RESPONSE_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "mounts": {
            "type": "object",
            "description": (
                "Map of mount path ('secret/', 'cubbyhole/', ...) to the "
                "mount descriptor (type, description, accessor, options, "
                "config, ...). The raw 'data' object from GET /v1/sys/mounts."
            ),
        },
    },
    "required": ["mounts"],
}


_VAULT_SYS_AUTH_LIST_RESPONSE_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "auth_methods": {
            "type": "object",
            "description": (
                "Map of auth mount path ('token/', 'userpass/', ...) to the "
                "method descriptor (type, description, accessor, config, "
                "...). The raw 'data' object from GET /v1/sys/auth."
            ),
        },
    },
    "required": ["auth_methods"],
}


_VAULT_SYS_HEALTH_LLM_INSTRUCTIONS: dict[str, Any] = {
    "when_to_use": (
        "Check whether a Vault target is reachable, unsealed, and serving "
        "requests. Use for an operator's 'is Vault up?' / 'is Vault "
        "sealed?' question before attempting a secret read. Read-only and "
        "unauthenticated on Vault's side — never mutates state and never "
        "returns secret content. Shares its implementation with the "
        "backplane's own Vault readiness probe. Answers for the one node "
        "behind the target's address; use vault.sys.raft.autopilot_state "
        "to see every node."
    ),
    "parameter_hints": {},
    "output_shape": (
        "{'ok': <bool>, 'detail': <str>, 'version': <str|null>, "
        "'cluster_name': <str|null>, 'sealed': <bool|null>, "
        "'initialized': <bool|null>}. On unreachable Vault: a "
        "connector_error OperationResult with extras.exception_class set "
        "to the requests/hvac error type."
    ),
}


_VAULT_SYS_SEAL_STATUS_LLM_INSTRUCTIONS: dict[str, Any] = {
    "when_to_use": (
        "Read Vault's seal state and unseal progress (type, threshold t, "
        "shares n, progress). Use when an operator asks about seal status "
        "or unseal progress specifically — finer-grained than "
        "vault.sys.health. Read-only; no secret content. Answers for the "
        "one node behind the target's address; use "
        "vault.sys.raft.autopilot_state to see every node."
    ),
    "parameter_hints": {},
    "output_shape": (
        "The raw seal-status object: {'type', 'sealed', 'initialized', "
        "'t', 'n', 'progress', 'version', ...}. On failure: a "
        "connector_error OperationResult with extras.exception_class."
    ),
}


_VAULT_SYS_MOUNTS_LIST_LLM_INSTRUCTIONS: dict[str, Any] = {
    "when_to_use": (
        "List the secret backends enabled on the Vault target (KV mounts, "
        "transit, pki, ...). Use to discover which mount path to read "
        "from before a vault.kv.read. Read-only; returns mount metadata, "
        "not secret values."
    ),
    "parameter_hints": {},
    "output_shape": (
        "{'mounts': {<mount-path>: {'type', 'description', 'accessor', "
        "'options', 'config', ...}}}. On failure: connector_error with "
        "extras.exception_class."
    ),
}


_VAULT_SYS_AUTH_LIST_LLM_INSTRUCTIONS: dict[str, Any] = {
    "when_to_use": (
        "List the auth methods enabled on the Vault target (token, "
        "userpass, approle, jwt, ...). Use to discover the auth surface "
        "before an identity-read op. Read-only; returns method metadata, "
        "not credentials."
    ),
    "parameter_hints": {},
    "output_shape": (
        "{'auth_methods': {<mount-path>: {'type', 'description', "
        "'accessor', 'config', ...}}}. On failure: connector_error with "
        "extras.exception_class."
    ),
}


async def vault_sys_health(target: Any, params: dict[str, Any]) -> dict[str, Any]:
    """Read Vault cluster health — shares the probe-path implementation.

    Op-id: ``vault.sys.health``.

    This handler does **not** duplicate the readiness-probe health
    check. It calls the same three
    :mod:`meho_backplane.auth.vault` seams the
    :meth:`~meho_backplane.connectors.vault.connector.VaultConnector.probe`
    method uses:

    * :func:`~meho_backplane.auth.vault._build_client` — an
      unauthenticated client built from settings (address, namespace,
      timeout). ``/v1/sys/health`` is an unauthenticated Vault
      endpoint, so no operator JWT / OIDC login is needed; the
      ``target`` argument is accepted to satisfy the dispatcher's
      typed-handler contract but is intentionally unused.
    * :func:`~meho_backplane.auth.vault._to_thread_read_health` — runs
      hvac's blocking ``sys.read_health_status(method="GET")`` off the
      event loop.
    * :func:`~meho_backplane.auth.vault._classify_health_response` —
      the canonical 200/429/472/473/501/503 → ``(ok, detail)``
      mapping. One change to Vault's health contract is fixed once and
      both the op and the probe inherit it.

    Parameters
    ----------
    target
        Unused. ``/v1/sys/health`` needs no operator credential; the
        parameter is part of the dispatcher's typed-handler signature.
    params
        Validated empty object (the schema forbids any key).

    Returns
    -------
    dict[str, Any]
        ``{"ok": <bool>, "detail": <str>, "version": <str|None>,
        "cluster_name": <str|None>, "sealed": <bool|None>,
        "initialized": <bool|None>}``. The classification fields come
        from :func:`_classify_health_response`; the descriptive fields
        are pulled from the JSON payload when Vault returned HTTP 200
        (a ``dict``) and are ``None`` on a non-200 response (hvac
        returns a :class:`requests.Response` there, which carries no
        decoded body).

    Raises
    ------
    requests.exceptions.ConnectionError | requests.exceptions.Timeout
        Vault unreachable (DNS/TCP/TLS/timeout). The dispatcher's
        ``connector_error`` branch records the class name in
        ``extras["exception_class"]`` so the agent sees a structured
        error, not a traceback.
    hvac.exceptions.VaultError
        Any Vault-side error hvac raises from the health read.
    """
    # ``target`` is unused on purpose — see the docstring. Binding it to
    # ``_`` documents the intent at the call boundary and keeps
    # unused-argument linters quiet without an inline suppression.
    _ = target

    settings = get_settings()
    client = _auth_vault._build_client(settings)
    payload = await _auth_vault._to_thread_read_health(client)
    ok, detail = _auth_vault._classify_health_response(payload)

    # hvac returns a decoded dict only for HTTP 200; non-200 responses
    # come back as a requests.Response with no decoded body, so the
    # descriptive fields are None there. ``_classify_health_response``
    # already extracted the ok/detail signal from either shape.
    if isinstance(payload, dict):
        return {
            "ok": ok,
            "detail": detail,
            "version": payload.get("version"),
            "cluster_name": payload.get("cluster_name"),
            "sealed": payload.get("sealed"),
            "initialized": payload.get("initialized"),
        }
    return {
        "ok": ok,
        "detail": detail,
        "version": None,
        "cluster_name": None,
        "sealed": None,
        "initialized": None,
    }


async def vault_sys_seal_status(
    operator: Operator, target: Any, params: dict[str, Any]
) -> dict[str, Any]:
    """Read Vault's seal status (``GET /v1/sys/seal-status``).

    Op-id: ``vault.sys.seal_status``.

    Routes through :func:`~meho_backplane.connectors.vault.target_auth.vault_client_for_target`
    for uniform per-operator audit attribution even though the Vault
    endpoint itself is unauthenticated. The hvac
    ``sys.read_seal_status()`` call is offloaded with
    :func:`asyncio.to_thread` because hvac is synchronous.

    Returns the raw seal-status object verbatim (``{"type", "sealed",
    "initialized", "t", "n", "progress", "version", ...}``).

    Raises
    ------
    meho_backplane.auth.vault.VaultClientError
        Login-phase failure (Vault unreachable, role denied). The
        dispatcher wraps it into a ``connector_error`` result.
    Exception
        Any error hvac raises from the seal-status read.
    """
    _ = params  # schema-validated empty object; no inputs to extract.
    async with vault_client_for_target(operator, target) as client:
        return await to_thread_checked(client.sys.read_seal_status)


async def vault_sys_mounts_list(
    operator: Operator, target: Any, params: dict[str, Any]
) -> dict[str, Any]:
    """List enabled secret backends (``GET /v1/sys/mounts``).

    Op-id: ``vault.sys.mounts.list``.

    Forwards the operator JWT via
    :func:`~meho_backplane.connectors.vault.target_auth.vault_client_for_target` (the
    mounts list is authenticated on Vault's side). The blocking hvac
    call runs in a worker thread.

    Returns ``{"mounts": <data>}`` where ``<data>`` is the ``data``
    object hvac returns from ``sys.list_mounted_secrets_engines()`` —
    a map of mount path to mount descriptor. The ``mounts`` wrapper
    key keeps the response a JSON object (JSONFlux/result-handle
    wrapping operates on object/array shapes) and names the payload
    for the agent.

    Raises
    ------
    meho_backplane.auth.vault.VaultClientError
        Login-phase failure. Wrapped into ``connector_error``.
    Exception
        Any error hvac raises from the mounts read.
    """
    _ = params
    async with vault_client_for_target(operator, target) as client:
        response = await to_thread_checked(client.sys.list_mounted_secrets_engines)
        # hvac returns the full Vault envelope ({request_id, data, ...}).
        # The mount map lives under ``data``; fall back to the whole
        # response on the (older-hvac) chance the envelope is unwrapped.
        mounts = response.get("data", response) if isinstance(response, dict) else response
        return {"mounts": mounts}


async def vault_sys_auth_list(
    operator: Operator, target: Any, params: dict[str, Any]
) -> dict[str, Any]:
    """List enabled auth methods (``GET /v1/sys/auth``).

    Op-id: ``vault.sys.auth.list``.

    Same shape and rationale as :func:`vault_sys_mounts_list`: operator
    JWT forwarded, blocking hvac call offloaded, the ``data`` object
    returned under an ``auth_methods`` wrapper key.

    Raises
    ------
    meho_backplane.auth.vault.VaultClientError
        Login-phase failure. Wrapped into ``connector_error``.
    Exception
        Any error hvac raises from the auth-methods read.
    """
    _ = params
    async with vault_client_for_target(operator, target) as client:
        response = await to_thread_checked(client.sys.list_auth_methods)
        auth_methods = response.get("data", response) if isinstance(response, dict) else response
        return {"auth_methods": auth_methods}


# Pre-existing G3.3 vault sys-read registrar; G0.9-T4a #731 adds the
# ``when_to_use`` kwarg to the four existing ``register_typed_operation``
# calls. Each call is already a self-contained block; splitting them into
# a per-op helper buys nothing. code-quality-allow: per-op block layout
async def register_vault_sys_typed_operations(
    *,
    embedding_service: EmbeddingService | None = None,
) -> None:
    """Upsert the Vault ``sys`` ops into ``endpoint_descriptor``.

    Registers the six read-only diagnostics ops plus the four
    ACL-policy ops (G3.15-T2 #1410: ``policy.read`` / ``policy.list``
    safe, ``policy.write`` / ``policy.delete`` dangerous + approval-
    gated). The policy handlers and schemas live in
    :mod:`meho_backplane.connectors.vault.ops_sys_policy`; the
    registration stays here so the whole ``sys`` group registers from
    one place.

    Queued onto the lifespan-driven registrar list from the package
    ``__init__`` alongside
    :func:`~meho_backplane.connectors.vault.ops.register_vault_typed_operations`.
    Idempotent on restart: a second call with unchanged descriptions
    is a no-op for the embedding pipeline (the body-hash skip path in
    :func:`~meho_backplane.operations.typed_register.register_typed_operation`).

    The ``embedding_service`` test seam matches the KV-v2 registrar so
    chassis tests can inject a stub instead of loading the ONNX model.
    """
    # Curated by T4b (#732); surfaced verbatim by
    # ``list_operation_groups``. Differentiates this diagnostic group
    # from the sibling ``kv`` (secret CRUD) and ``auth`` (identity
    # inspection) groups so the agent routes 'is Vault up?' / 'where
    # are things mounted?' questions here. G3.15-T2 (#1410) extends it
    # with the ACL-policy CRUD verbs.
    sys_when_to_use = (
        "Use for Vault target diagnostics, mount-surface "
        "introspection, and ACL-policy management: 'is this Vault "
        "reachable / unsealed / serving traffic?' (sys.health), 'is "
        "it sealed and how many key shares are needed?' "
        "(sys.seal_status), 'is every node of the cluster up, and how "
        "many more may fail?' (sys.ha_status / sys.raft.autopilot_state "
        "— health and seal_status answer for one node only), 'which "
        "secret engines are mounted at which paths?' (sys.mounts.list), 'which auth methods are "
        "mounted?' (sys.auth.list), 'what does this policy grant / "
        "which policies exist?' (sys.policy.read / sys.policy.list), "
        "and creating, replacing, or deleting an ACL policy "
        "(sys.policy.write / sys.policy.delete — dangerous, approval-"
        "gated). The diagnostics and policy-read ops are read-only and "
        "return mount/policy metadata, never secret values. The right "
        "group when triaging connectivity, mapping mountpoints before "
        "drilling into a path with the 'kv' group, inspecting per-"
        "backend role config (read-only) via the 'auth' group, or "
        "governing who can read which secrets via ACL policies."
    )
    await register_typed_operation(
        product="vault",
        version="1.x",
        impl_id="vault",
        op_id="vault.sys.health",
        effect="read",
        deletes=False,
        cannot_be_undone=False,
        runs_caller_code=False,
        turns_off_safeguard=False,
        interrupts_service=False,
        credential="none",
        changes_rights=False,
        caller_address=False,
        handler=vault_sys_health,
        summary="Check HashiCorp Vault cluster health (reachable / sealed / serving).",
        description=(
            "Reads GET /v1/sys/health via the unauthenticated, settings-"
            "driven client and classifies the 200/429/472/473/501/503 "
            "response into (ok, detail). Shares its implementation with "
            "the backplane's Vault readiness probe — they cannot drift. "
            "Read-only; never returns secret content. Unreachable Vault "
            "surfaces as a connector_error OperationResult with the "
            "requests/hvac error class in extras.exception_class. Answers "
            "for the one node behind the target's address; use "
            "vault.sys.raft.autopilot_state to see every node."
        ),
        parameter_schema=_NO_PARAMS_SCHEMA,
        response_schema=_VAULT_SYS_HEALTH_RESPONSE_SCHEMA,
        group_key="sys",
        when_to_use=sys_when_to_use,
        tags=["read-only", "diagnostics", "health"],
        safety_level="safe",
        requires_approval=False,
        llm_instructions=_VAULT_SYS_HEALTH_LLM_INSTRUCTIONS,
        embedding_service=embedding_service,
    )
    await register_typed_operation(
        product="vault",
        version="1.x",
        impl_id="vault",
        op_id="vault.sys.seal_status",
        effect="read",
        deletes=False,
        cannot_be_undone=False,
        runs_caller_code=False,
        turns_off_safeguard=False,
        interrupts_service=False,
        credential="none",
        changes_rights=False,
        caller_address=False,
        handler=vault_sys_seal_status,
        summary="Read HashiCorp Vault seal status and unseal progress.",
        description=(
            "Reads GET /v1/sys/seal-status and returns the raw seal-"
            "status object (type, sealed, initialized, threshold t, "
            "shares n, progress, version). Read-only; no secret content. "
            "Answers for the one node behind the target's address; use "
            "vault.sys.raft.autopilot_state to see every node."
        ),
        parameter_schema=_NO_PARAMS_SCHEMA,
        response_schema=_VAULT_SYS_SEAL_STATUS_RESPONSE_SCHEMA,
        group_key="sys",
        when_to_use=sys_when_to_use,
        tags=["read-only", "diagnostics", "seal"],
        safety_level="safe",
        requires_approval=False,
        llm_instructions=_VAULT_SYS_SEAL_STATUS_LLM_INSTRUCTIONS,
        embedding_service=embedding_service,
    )
    await register_typed_operation(
        product="vault",
        version="1.x",
        impl_id="vault",
        op_id="vault.sys.mounts.list",
        effect="read",
        deletes=False,
        cannot_be_undone=False,
        runs_caller_code=False,
        turns_off_safeguard=False,
        interrupts_service=False,
        credential="none",
        changes_rights=False,
        caller_address=False,
        handler=vault_sys_mounts_list,
        summary="List the secret backends enabled on a HashiCorp Vault target.",
        description=(
            "Reads GET /v1/sys/mounts via the operator's OIDC-forwarded "
            "JWT and returns the mount map under a 'mounts' key (path -> "
            "{type, description, accessor, options, config, ...}). Read-"
            "only; returns mount metadata, not secret values."
        ),
        parameter_schema=_NO_PARAMS_SCHEMA,
        response_schema=_VAULT_SYS_MOUNTS_LIST_RESPONSE_SCHEMA,
        group_key="sys",
        when_to_use=sys_when_to_use,
        tags=["read-only", "diagnostics", "mounts"],
        safety_level="safe",
        requires_approval=False,
        llm_instructions=_VAULT_SYS_MOUNTS_LIST_LLM_INSTRUCTIONS,
        embedding_service=embedding_service,
    )
    await register_typed_operation(
        product="vault",
        version="1.x",
        impl_id="vault",
        op_id="vault.sys.auth.list",
        effect="read",
        deletes=False,
        cannot_be_undone=False,
        runs_caller_code=False,
        turns_off_safeguard=False,
        interrupts_service=False,
        credential="none",
        changes_rights=False,
        caller_address=False,
        handler=vault_sys_auth_list,
        summary="List the auth methods enabled on a HashiCorp Vault target.",
        description=(
            "Reads GET /v1/sys/auth via the operator's OIDC-forwarded "
            "JWT and returns the auth-method map under an 'auth_methods' "
            "key (path -> {type, description, accessor, config, ...}). "
            "Read-only; returns method metadata, not credentials."
        ),
        parameter_schema=_NO_PARAMS_SCHEMA,
        response_schema=_VAULT_SYS_AUTH_LIST_RESPONSE_SCHEMA,
        group_key="sys",
        when_to_use=sys_when_to_use,
        tags=["read-only", "diagnostics", "auth-methods"],
        safety_level="safe",
        requires_approval=False,
        llm_instructions=_VAULT_SYS_AUTH_LIST_LLM_INSTRUCTIONS,
        embedding_service=embedding_service,
    )
    # Cluster-wide node reads. health / seal_status answer for the one
    # node behind the target's address; these two list every node so a
    # standby that came back sealed after a restart is visible.
    await register_typed_operation(
        product="vault",
        version="1.x",
        impl_id="vault",
        op_id="vault.sys.ha_status",
        effect="read",
        deletes=False,
        cannot_be_undone=False,
        runs_caller_code=False,
        turns_off_safeguard=False,
        interrupts_service=False,
        credential="none",
        changes_rights=False,
        caller_address=False,
        handler=vault_sys_ha_status,
        summary="List every node of a HashiCorp Vault cluster and which one is active.",
        description=(
            "Reads GET /v1/sys/ha-status and returns one row per cluster "
            "node under 'nodes' (hostname, api_address, active_node, "
            "last_echo, version). Shows the whole cluster, not only the "
            "node behind the target's address. Read-only; no secret "
            "content. Needs 'read' on 'sys/ha-status'."
        ),
        parameter_schema=VAULT_SYS_CLUSTER_PARAMETER_SCHEMA,
        response_schema=VAULT_SYS_HA_STATUS_RESPONSE_SCHEMA,
        group_key="sys",
        when_to_use=sys_when_to_use,
        tags=["read-only", "diagnostics", "cluster", "ha"],
        safety_level="safe",
        requires_approval=False,
        llm_instructions=VAULT_SYS_HA_STATUS_LLM_INSTRUCTIONS,
        embedding_service=embedding_service,
    )
    await register_typed_operation(
        product="vault",
        version="1.x",
        impl_id="vault",
        op_id="vault.sys.raft.autopilot_state",
        effect="read",
        deletes=False,
        cannot_be_undone=False,
        runs_caller_code=False,
        turns_off_safeguard=False,
        interrupts_service=False,
        credential="none",
        changes_rights=False,
        caller_address=False,
        handler=vault_sys_raft_autopilot_state,
        summary="Show the health of every raft server in a HashiCorp Vault cluster.",
        description=(
            "Reads GET /v1/sys/storage/raft/autopilot/state and returns "
            "healthy, failure_tolerance, leader, and one row per raft "
            "server under 'servers'. A sealed standby shows as "
            "healthy=false. Raft storage only. Read-only; no secret "
            "content. Needs 'read' on 'sys/storage/raft/autopilot/state'."
        ),
        parameter_schema=VAULT_SYS_CLUSTER_PARAMETER_SCHEMA,
        response_schema=VAULT_SYS_RAFT_AUTOPILOT_STATE_RESPONSE_SCHEMA,
        group_key="sys",
        when_to_use=sys_when_to_use,
        tags=["read-only", "diagnostics", "cluster", "raft"],
        safety_level="safe",
        requires_approval=False,
        llm_instructions=VAULT_SYS_RAFT_AUTOPILOT_STATE_LLM_INSTRUCTIONS,
        embedding_service=embedding_service,
    )
    # G3.15-T2 (#1410) ACL-policy ops. Reads are safe; writes/deletes are
    # dangerous + approval-gated (a bad HCL body can lock everyone out).
    await register_typed_operation(
        product="vault",
        version="1.x",
        impl_id="vault",
        op_id="vault.sys.policy.read",
        effect="read",
        deletes=False,
        cannot_be_undone=False,
        runs_caller_code=False,
        turns_off_safeguard=False,
        interrupts_service=False,
        credential="none",
        changes_rights=False,
        caller_address=False,
        handler=vault_sys_policy_read,
        summary="Read one HashiCorp Vault ACL policy body by name.",
        description=(
            "Reads GET /v1/sys/policy/<name> via the operator's OIDC-"
            "forwarded JWT and returns {'name', 'rules'} where 'rules' "
            "is the stored HCL/JSON policy body. Read-only; returns ACL "
            "policy text, not secret values."
        ),
        parameter_schema=VAULT_SYS_POLICY_READ_PARAMETER_SCHEMA,
        response_schema=VAULT_SYS_POLICY_READ_RESPONSE_SCHEMA,
        group_key="sys",
        when_to_use=sys_when_to_use,
        tags=["read-only", "policy", "acl"],
        safety_level="safe",
        requires_approval=False,
        llm_instructions=VAULT_SYS_POLICY_READ_LLM_INSTRUCTIONS,
        embedding_service=embedding_service,
    )
    await register_typed_operation(
        product="vault",
        version="1.x",
        impl_id="vault",
        op_id="vault.sys.policy.list",
        effect="read",
        deletes=False,
        cannot_be_undone=False,
        runs_caller_code=False,
        turns_off_safeguard=False,
        interrupts_service=False,
        credential="none",
        changes_rights=False,
        caller_address=False,
        handler=vault_sys_policy_list,
        summary="List the configured ACL policy names on a HashiCorp Vault target.",
        description=(
            "Reads GET /v1/sys/policy via the operator's OIDC-forwarded "
            "JWT and returns {'policies': [<name>, ...]} (always includes "
            "the built-in 'default' / 'root'). Read-only; names only, no "
            "policy bodies."
        ),
        parameter_schema=VAULT_SYS_POLICY_LIST_PARAMETER_SCHEMA,
        response_schema=VAULT_SYS_POLICY_LIST_RESPONSE_SCHEMA,
        group_key="sys",
        when_to_use=sys_when_to_use,
        tags=["read-only", "policy", "acl"],
        safety_level="safe",
        requires_approval=False,
        llm_instructions=VAULT_SYS_POLICY_LIST_LLM_INSTRUCTIONS,
        embedding_service=embedding_service,
    )
    await register_typed_operation(
        product="vault",
        version="1.x",
        impl_id="vault",
        op_id="vault.sys.policy.write",
        effect="change",
        deletes=True,
        cannot_be_undone=True,
        runs_caller_code=False,
        turns_off_safeguard=False,
        interrupts_service=False,
        credential="none",
        caller_address=False,
        handler=vault_sys_policy_write,
        summary="Create or replace a HashiCorp Vault ACL policy (dangerous, approval-gated).",
        description=(
            "Writes PUT /v1/sys/policy/<name> via the operator's OIDC-"
            "forwarded JWT, replacing any existing policy of the same "
            "name in full with the supplied HCL/JSON body. DANGEROUS: a "
            "bad body can lock operators out or silently widen access. "
            "Approval-gated. Returns {'name', 'written': true} on success."
        ),
        parameter_schema=VAULT_SYS_POLICY_WRITE_PARAMETER_SCHEMA,
        response_schema=VAULT_SYS_POLICY_WRITE_RESPONSE_SCHEMA,
        group_key="sys",
        when_to_use=sys_when_to_use,
        tags=["write", "policy", "acl", "dangerous"],
        safety_level="dangerous",
        requires_approval=True,
        hard_to_undo="overwrites",
        changes_rights=True,
        llm_instructions=VAULT_SYS_POLICY_WRITE_LLM_INSTRUCTIONS,
        embedding_service=embedding_service,
    )
    await register_typed_operation(
        product="vault",
        version="1.x",
        impl_id="vault",
        op_id="vault.sys.policy.delete",
        effect="change",
        deletes=True,
        cannot_be_undone=True,
        runs_caller_code=False,
        turns_off_safeguard=False,
        interrupts_service=False,
        credential="none",
        caller_address=False,
        handler=vault_sys_policy_delete,
        summary="Delete a HashiCorp Vault ACL policy by name (dangerous, approval-gated).",
        description=(
            "Deletes DELETE /v1/sys/policy/<name> via the operator's "
            "OIDC-forwarded JWT. DANGEROUS: removing a policy immediately "
            "revokes the access it granted to every token/entity bound "
            "to it. Approval-gated. Returns {'name', 'deleted': true} on "
            "success (deleting a non-existent policy is a no-op success)."
        ),
        parameter_schema=VAULT_SYS_POLICY_DELETE_PARAMETER_SCHEMA,
        response_schema=VAULT_SYS_POLICY_DELETE_RESPONSE_SCHEMA,
        group_key="sys",
        when_to_use=sys_when_to_use,
        tags=["write", "policy", "acl", "dangerous"],
        safety_level="dangerous",
        requires_approval=True,
        hard_to_undo="deletes",
        changes_rights=True,
        llm_instructions=VAULT_SYS_POLICY_DELETE_LLM_INSTRUCTIONS,
        embedding_service=embedding_service,
    )
    # G3.15-T5 (#1413) sys bootstrap writes — auth-method + secret-mount
    # enable/tune, the last slice of the /vault-admin write surface.
    # Enables are dangerous (a new auth method / secret engine widens the
    # cluster surface); tunes are caution (reconfigure an existing mount).
    # All four are approval-gated. Enables are idempotent-tolerant (an
    # already-enabled path returns created=False, not an error).
    await register_typed_operation(
        product="vault",
        version="1.x",
        impl_id="vault",
        op_id="vault.sys.auth.enable",
        effect="change",
        deletes=False,
        cannot_be_undone=False,
        runs_caller_code=False,
        turns_off_safeguard=False,
        interrupts_service=False,
        credential="none",
        caller_address=False,
        handler=vault_sys_auth_enable,
        summary="Enable a HashiCorp Vault auth method (dangerous, approval-gated).",
        description=(
            "Enables an auth method (userpass, approle, jwt, kubernetes, "
            "...) at a mount path via POST /v1/sys/auth/<path>. DANGEROUS: "
            "opens a new login path into the cluster. Approval-gated. "
            "Idempotent — re-enabling the same type at the same path "
            "returns {'created': false}. Returns {'path', 'method_type', "
            "'created'}."
        ),
        parameter_schema=VAULT_SYS_AUTH_ENABLE_PARAMETER_SCHEMA,
        response_schema=VAULT_SYS_AUTH_ENABLE_RESPONSE_SCHEMA,
        group_key="sys",
        when_to_use=sys_when_to_use,
        tags=["write", "auth-methods", "bootstrap", "dangerous"],
        safety_level="dangerous",
        requires_approval=True,
        changes_rights=True,
        llm_instructions=VAULT_SYS_AUTH_ENABLE_LLM_INSTRUCTIONS,
        embedding_service=embedding_service,
    )
    await register_typed_operation(
        product="vault",
        version="1.x",
        impl_id="vault",
        op_id="vault.sys.auth.tune",
        effect="change",
        deletes=False,
        cannot_be_undone=False,
        runs_caller_code=False,
        turns_off_safeguard=False,
        interrupts_service=False,
        credential="none",
        changes_rights=False,
        caller_address=False,
        handler=vault_sys_auth_tune,
        summary="Tune an enabled HashiCorp Vault auth method (caution, approval-gated).",
        description=(
            "Tunes an already-enabled auth method's mount config (lease "
            "TTLs, description, listing visibility) via POST "
            "/v1/sys/auth/<path>/tune. CAUTION: reconfigures an existing "
            "mount; the method must already be enabled. Approval-gated. "
            "Returns {'path', 'tuned': true} on success."
        ),
        parameter_schema=VAULT_SYS_AUTH_TUNE_PARAMETER_SCHEMA,
        response_schema=VAULT_SYS_AUTH_TUNE_RESPONSE_SCHEMA,
        group_key="sys",
        when_to_use=sys_when_to_use,
        tags=["write", "auth-methods", "bootstrap", "caution"],
        safety_level="caution",
        requires_approval=True,
        llm_instructions=VAULT_SYS_AUTH_TUNE_LLM_INSTRUCTIONS,
        embedding_service=embedding_service,
    )
    await register_typed_operation(
        product="vault",
        version="1.x",
        impl_id="vault",
        op_id="vault.sys.mounts.enable",
        effect="change",
        deletes=False,
        cannot_be_undone=False,
        runs_caller_code=False,
        turns_off_safeguard=False,
        interrupts_service=False,
        credential="none",
        changes_rights=False,
        caller_address=False,
        handler=vault_sys_mounts_enable,
        summary="Enable a HashiCorp Vault secret engine (dangerous, approval-gated).",
        description=(
            "Enables a secret engine (kv, transit, pki, database, ...) at "
            "a mount path via POST /v1/sys/mounts/<path>. DANGEROUS: "
            "stands up a new secret-management surface. Approval-gated. "
            "Idempotent — re-enabling the same type at the same path "
            "returns {'created': false}. Returns {'path', 'backend_type', "
            "'created'}."
        ),
        parameter_schema=VAULT_SYS_MOUNTS_ENABLE_PARAMETER_SCHEMA,
        response_schema=VAULT_SYS_MOUNTS_ENABLE_RESPONSE_SCHEMA,
        group_key="sys",
        when_to_use=sys_when_to_use,
        tags=["write", "mounts", "bootstrap", "dangerous"],
        safety_level="dangerous",
        requires_approval=True,
        level_reason=(
            "turns on a new store for secrets; set on purpose, a move down needs the owner's word"
        ),
        llm_instructions=VAULT_SYS_MOUNTS_ENABLE_LLM_INSTRUCTIONS,
        embedding_service=embedding_service,
    )
    await register_typed_operation(
        product="vault",
        version="1.x",
        impl_id="vault",
        op_id="vault.sys.mounts.tune",
        effect="change",
        deletes=False,
        cannot_be_undone=False,
        runs_caller_code=False,
        turns_off_safeguard=False,
        interrupts_service=False,
        credential="none",
        changes_rights=False,
        caller_address=False,
        handler=vault_sys_mounts_tune,
        summary="Tune an enabled HashiCorp Vault secret engine (caution, approval-gated).",
        description=(
            "Tunes an already-enabled secret engine's mount config (lease "
            "TTLs, description, listing visibility) via POST "
            "/v1/sys/mounts/<path>/tune. CAUTION: reconfigures an existing "
            "mount; the engine must already be enabled. Approval-gated. "
            "Returns {'path', 'tuned': true} on success."
        ),
        parameter_schema=VAULT_SYS_MOUNTS_TUNE_PARAMETER_SCHEMA,
        response_schema=VAULT_SYS_MOUNTS_TUNE_RESPONSE_SCHEMA,
        group_key="sys",
        when_to_use=sys_when_to_use,
        tags=["write", "mounts", "bootstrap", "caution"],
        safety_level="caution",
        requires_approval=True,
        llm_instructions=VAULT_SYS_MOUNTS_TUNE_LLM_INSTRUCTIONS,
        embedding_service=embedding_service,
    )
