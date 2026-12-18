# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Shared operator-context Vault KV-v2 basic-credentials reader.

The single reusable helper every REST connector loader uses to resolve a
target's ``secret_ref`` to vendor credentials, reading a KV-v2 secret
**under the operator's identity**. The vmware loader (G3.9-T3 #942) and
the REST fan-out (#G3.10) both consume :func:`load_basic_credentials`
rather than each re-deriving the hvac call — one implementation, one
tested error contract.

Why this exists as its own module
=================================

The exact read already exists inside the Vault connector op
(:func:`meho_backplane.connectors.vault.ops._vault_kv_read`,
``vault/ops.py:294``): ``async with vault_client_for_operator(operator)
as client: client.secrets.kv.v2.read_secret_version(...)`` then a
structural unwrap of ``data["data"]``. That handler is coupled to the
op-dispatch surface — it returns ``{"data", "version"}``, a scalar shape
the dispatcher's default reducer passes through verbatim, and is
registered as a typed op with a JSON schema. A connector *loader* needs something narrower: a plain
``dict[str, str]`` of named fields and an error contract distinct from
the dispatcher's ``connector_error`` branch. So this helper reuses the
lower-level primitive (:func:`vault_client_for_operator` +
``read_secret_version``), not the op handler.

The locked decision
===================

Per :doc:`docs/architecture/connector-auth.md` (Option A,
operator-context), the per-target Vault read forwards the operator's
validated Keycloak JWT to Vault's JWT/OIDC auth method via
:func:`~meho_backplane.auth.vault.vault_client_for_operator`. That gives
per-operator RBAC (templated ACL policy) and per-operator audit (Vault
attributes the read to the operator's Identity entity) through the single
``meho-mcp`` role.

System-initiated calls have no operator JWT
-------------------------------------------

Background/scheduled work runs as a synthesised system operator with
``raw_jwt=""``. Such a call cannot perform an operator-context *Vault*
read, so the Vault backend **fails closed** with a clear error rather than
silently falling back. A backplane-AppRole fallback is a later, additive
option to file only when a concrete need exists — not built speculatively
now.

That guard is per-backend, not shared (#2642). A store MEHO can read under
a *deployment* identity (GSM SA-direct ADC) is able to serve a
system-initiated call, and the check-runner can be given a Keycloak
service-principal token of its own
(:mod:`meho_backplane.auth.runner_identity`) so background dispatch carries
a real operator-context JWT. Hoisting the empty-JWT check into the shared
dispatch would fail both of those closed before the backend is even
resolved, so it lives on the backend whose auth model requires it.

Note what the second of those means on Vault: configuring a check-runner
principal is what *ends* the fail-closed carve-out here. The guard below is
a JWT-presence test, not an authorisation decision — once the runner has a
token, whether the read succeeds is Vault-side role configuration, and the
``meho-mcp`` role this project documents (``bound_audiences`` only, policy
``read`` on all of ``secret/data/meho/*``) accepts the runner principal
as-is and grants it every target credential. Operators enabling
``checkRunner.*`` on Vault are told to bound the role first; see
``docs/cross-repo/vault-provisioning.md`` § "Bounding the check-runner
principal".

The ``secret_ref`` shape
========================

``secret_ref`` is a Vault path **string** (``Target.secret_ref`` is
``str | None``; the DB column is ``Text``) — *not* an embedded dict (the
bind9 anti-shape; see the research doc §1). It addresses a KV-v2 secret
under the ``mount`` (default ``"secret"``, the dev-mode + consumer
convention; pass ``mount=`` for a non-default mount). The secret's data
dict must carry the requested ``fields`` (default ``("username",
"password")``).

No secret in logs
=================

The helper's structlog events carry only ``target`` / ``host`` / the
requested field *names* — never a credential value. The returned dict is
treated as ephemeral in-memory state (the Terraform discipline from the
research doc §5): it never enters a log event, an ``OperationResult``, or
any durable artifact.
"""

from __future__ import annotations

import dataclasses
import re
import time
from collections.abc import Mapping
from typing import Protocol, runtime_checkable

import hvac.exceptions
import requests.exceptions
import structlog

from meho_backplane.auth.operator import Operator
from meho_backplane.auth.secret_read_as import record_caller_kv_read
from meho_backplane.auth.send_check import to_thread_checked
from meho_backplane.auth.vault import VaultClientError, vault_client_for_operator
from meho_backplane.connectors._shared.credential_backend import (
    WRAPPED_CREDENTIAL_SCHEME,
    CredentialsReadError,
    SecretReadFailure,
    SecretReadFault,
    note_secret_read_failure,
    note_secret_read_success,
    parse_credential_scheme,
    register_credential_backend,
    resolve_credential_backend,
    split_credential_ref,
)
from meho_backplane.connectors._shared.gsm_creds import (
    ALLOWED_PROJECTS_SETTING,
    check_gsm_target_ref,
    gsm_project_of,
    gsm_secret_place,
    is_gsm_project_allowed,
)
from meho_backplane.settings import get_settings

__all__ = [
    "DEFAULT_BASIC_CREDENTIAL_FIELDS",
    "DEFAULT_KV_MOUNT",
    "BasicCredentialsTargetLike",
    "CredentialsReadError",
    "OperatorTokenRequiredError",
    "SecretRefReadError",
    "SecretRefScopeError",
    "TargetSecretForbiddenError",
    "TargetSecretNotFoundError",
    "TargetSecretReadFailedError",
    "VaultCredentialBackend",
    "VaultCredentialsReadError",
    "check_param_secret_ref",
    "load_basic_credentials",
    "load_param_secret_data",
    "load_vault_secret_data",
    "missing_secret_field_map_sources",
    "secret_field_map_of",
    "secret_ref_prefix",
    "strip_credential_value",
]

#: KV-v2 mount the consumer convention addresses secrets under. Dev mode
#: mounts ``secret/`` as v2 by default and the consumer ``targets.yaml``
#: ``secret_ref`` paths live under it, so the helper defaults here and a
#: caller only passes ``mount=`` for a non-default mount. Mirrors
#: ``vault/ops.py``'s ``_DEFAULT_KV_MOUNT``.
DEFAULT_KV_MOUNT: str = "secret"

#: The basic-credentials field names a vendor session-establish call
#: needs. Kept as a module constant so connector loaders and tests share
#: one source of truth.
DEFAULT_BASIC_CREDENTIAL_FIELDS: tuple[str, ...] = ("username", "password")


def strip_credential_value(value: object) -> str:
    """Coerce a Vault secret field to the credential string sent upstream.

    Coerces to ``str`` (a numeric secret field round-trips as the string a
    vendor expects) and strips surrounding whitespace -- above all a trailing
    newline, the single most common secret-storage artifact: ``echo`` without
    ``-n``, ``jq -r``, a text editor's final newline, ``vault kv put k=@file``
    on a file ending in ``\\n``, a ``k=-`` heredoc. A connector forwards the
    field **verbatim** in a Basic-auth header, a Bearer token, or a
    token-request body, so a stray ``\\n`` turns a valid secret into an
    upstream 401/``unauthorized_client`` that reads like a permissions, realm,
    or grant-config problem -- a multi-hour chase for a one-byte artifact. No
    vendor credential legitimately carries leading or trailing whitespace, so
    stripping is always safe and is applied to every credential field every
    connector loads from Vault. Internal whitespace is preserved -- only the
    surrounding artifact is removed.
    """
    return str(value).strip()


@runtime_checkable
class BasicCredentialsTargetLike(Protocol):
    """Minimum target shape :func:`load_basic_credentials` reads.

    Structural Protocol — the concrete ``Target`` model in
    :mod:`meho_backplane.targets` (G0.3 #224) satisfies this unchanged,
    as does any per-connector duck-typed target stub.

    Fields:

    * ``name`` — names the target in error messages and log events.
    * ``host`` — logged alongside ``name`` for operator attribution
      (never a credential value).
    * ``secret_ref`` — the Vault KV-v2 path string the helper reads.
      ``None`` is rejected with a clear error (an unconfigured target).

    A target may also carry an optional ``secret_field_map`` (#3711). It is
    not part of the Protocol because most target-like stubs (a secret ref
    taken from op params, for example) must not have one; the loaders read
    it with :func:`secret_field_map_of`.

    The loaders only read these fields, so the Protocol declares them as
    read-only properties. A plain attribute satisfies a read-only property,
    so the concrete models and the test stubs keep working, and so does the
    read-only ``Target`` of the connector kit (``meho_connector_kit``).
    """

    @property
    def name(self) -> str: ...

    @property
    def host(self) -> str: ...

    @property
    def secret_ref(self) -> str | None: ...


class VaultCredentialsReadError(CredentialsReadError):
    """Read-phase failure resolving a target's KV-v2 basic credentials.

    Raised when the operator-context Vault *login* succeeded (or was
    refused before it started) but the *read* could not produce the
    requested credential fields:

    * empty ``operator.raw_jwt`` — the fail-closed system-call carve-out
      (no authenticated operator to read under), raised as the
      :class:`OperatorTokenRequiredError` subclass;
    * ``target.secret_ref`` is unset — the target is unconfigured;
    * the KV-v2 payload is missing a requested field — a misconfigured
      Vault secret.

    This is deliberately distinct from
    :class:`~meho_backplane.auth.vault.VaultClientError` and its
    subclasses, which signal *login-phase* failures (Vault unreachable,
    role denied). The two-phase split mirrors ``vault/ops.py``'s
    ``VaultClientError``-vs-other contract: a caller that needs to render
    an operator-actionable detail string can catch
    :class:`VaultClientError` for "login phase" and
    :class:`VaultCredentialsReadError` for "read phase". A read of a
    missing field never surfaces as a bare ``KeyError``.

    The message names the target and (where relevant) the missing field.
    It **never** echoes a credential value.

    Subclasses the backend-neutral
    :class:`~meho_backplane.connectors._shared.credential_backend.CredentialsReadError`
    (#2642) so a caller that means "the credential could not be read" catches
    the base and still sees a GSM-backend failure, while everything that
    already catches this class keeps working unchanged.
    """


class OperatorTokenRequiredError(VaultCredentialsReadError):
    """The credential read was refused because the call has no person's token.

    Raised by :meth:`VaultCredentialBackend.load_secret_data` before any
    network round-trip when ``operator.raw_jwt`` is empty: a
    system-initiated call (the topology scheduler, a legacy
    ``execute()`` shim) cannot read a target's
    credentials from Vault. The connectors' own guards in front of their
    credential caches raise it too, for any credential store (#7435).
    Callers that treat that refusal as an
    expected outcome (#4952) catch this class; every other read-phase
    failure stays a plain :class:`VaultCredentialsReadError`.
    """


class TargetSecretReadFailedError(Exception):
    """The read of the target's own ``secret_ref`` did not get an answer.

    Raised by the shared loader when the Vault client (``requests``) fails
    during the read: a timeout, a lost connection or a cut answer. It is a
    plain error of the step before the call, so the call to the target has
    not started yet. It has its own type, so the rule for uncertain results
    (:mod:`meho_backplane.operations.uncertain_outcome`) keeps it a plain
    failure that can run again, while the same ``requests`` fault during a
    Vault change counts as uncertain. The message names the target and the
    class of the fault, never the Vault URL or the client text.
    """

    def __init__(self, *, target_name: str, cause: BaseException) -> None:
        self.target_name = target_name
        self.cause_class = type(cause).__name__
        super().__init__(
            f"the secret of target {target_name!r} could not be read from Vault "
            f"({self.cause_class}); the call to the target did not start"
        )


def secret_ref_prefix(secret_ref: str) -> str:
    """Cut *secret_ref* to its scheme and first path segment (#3864).

    ``tenants/abc/kc-password`` becomes ``tenants/…`` and
    ``gsm:proj/secret#pw`` becomes ``gsm:proj/…``. A ref with one segment
    becomes ``…``. Errors and audit rows use this so they show where the
    read went without the full path.
    """
    ref = secret_ref.strip()
    scheme = parse_credential_scheme(ref)
    head = f"{scheme}:" if scheme is not None else ""
    rest = ref.partition(":")[2] if scheme is not None else ref
    first, sep, _ = rest.partition("/")
    return f"{head}{first}/…" if sep and first else f"{head}…"


class SecretRefReadError(VaultCredentialsReadError):
    """A secret named in the op params could not be read (#3864).

    Raised by a handler that reads a secret ref from its own params, for
    example the ``password_secret_ref`` of ``keycloak.user.create``. This is
    not the target's own ``secret_ref``. The dispatcher maps it to the
    ``vault_credentials_read_error`` result, so the caller and the audit row
    see a clear error and never a success.

    ``ref_prefix`` is the ref cut by :func:`secret_ref_prefix`.
    ``cause_class`` is the class name of the store error (for example
    ``Forbidden`` or ``InvalidPath``). The message carries only these two
    and the param name, never the full path or a secret value.
    """

    def __init__(self, *, param: str, secret_ref: str, cause: BaseException) -> None:
        self.param = param
        self.ref_prefix = secret_ref_prefix(secret_ref)
        self.cause_class = type(cause).__name__
        super().__init__(
            f"could not read {param} at {self.ref_prefix!r} from the credential "
            f"store ({self.cause_class})"
        )


class SecretRefScopeError(SecretRefReadError):
    """A secret named in the op params is not one the caller may name.

    Raised by :func:`check_param_secret_ref` before any store read: a Vault
    path outside the caller's tenant prefix, a ``gsm:`` secret in a project
    that ``GSM_PARAM_ALLOWED_PROJECTS`` does not list, or a store kind a
    parameter may not name. It is a :class:`SecretRefReadError`, so the
    dispatcher turns it into the same ``vault_credentials_read_error``
    result. The message names the param, the ref cut by
    :func:`secret_ref_prefix` and the reason, never the full path.
    """

    def __init__(self, *, param: str, secret_ref: str, reason: str) -> None:
        self.param = param
        self.ref_prefix = secret_ref_prefix(secret_ref)
        self.cause_class = type(self).__name__
        VaultCredentialsReadError.__init__(
            self, f"{param} at {self.ref_prefix!r} was refused before any read: {reason}"
        )


class TargetSecretNotFoundError(Exception):
    """Vault has no secret at the target's own ``secret_ref``.

    Raised by the shared loader when the KV-v2 read of ``target.secret_ref``
    answers "not found" (hvac ``InvalidPath``). The dispatcher turns it into
    the ``target_secret_not_found`` result, which names the target and the
    ref and says how to fix it. The message never carries the Vault URL or
    the hvac text.

    It is a plain :class:`Exception`, not a :class:`CredentialsReadError`.
    Connector code catches ``CredentialsReadError`` around a credential
    read and folds it into a softer answer, for example a ``fingerprint``
    that returns ``reachable=False`` and an ``about`` op that then raises a
    generic connector error. This error passes those handlers the same way
    hvac ``InvalidPath`` does, so the dispatcher always sees it and the
    caller always gets the ``target_secret_not_found`` answer.
    """

    def __init__(self, *, target_name: str, secret_ref: str) -> None:
        self.target_name = target_name
        self.secret_ref = secret_ref
        super().__init__(
            f"Vault has no secret at secret_ref {secret_ref!r} of target {target_name!r}"
        )


def _structural_unwrap(payload: object, *, target_name: str) -> dict[str, object]:
    """Unwrap hvac's ``read_secret_version`` payload to the secret data dict.

    KV-v2's GET on ``/{mount}/data/{path}`` returns
    ``{"data": {"data": {<secret kv>}, "metadata": {...}}}``. The secret
    content is the *nested* ``data["data"]`` — the same double-unwrap
    ``vault/ops.py:308`` performs. A malformed payload (missing either
    ``data`` level) raises :class:`VaultCredentialsReadError` naming the
    target rather than a bare ``KeyError`` deep inside hvac's response.
    """
    outer = payload.get("data") if isinstance(payload, dict) else None
    secret_data = outer.get("data") if isinstance(outer, dict) else None
    if not isinstance(secret_data, dict):
        raise VaultCredentialsReadError(
            f"vault KV-v2 read for target {target_name!r} returned a malformed "
            "payload: expected a nested 'data.data' object holding the secret fields"
        )
    return secret_data


def _is_api_path_shaped(secret_ref: str) -> bool:
    """Return ``True`` when *secret_ref* carries a KV-v2 API-path signature.

    ``secret_ref`` must be the *logical* KV-v2 path relative to the mount —
    hvac's ``read_secret_version`` builds the wire URL as
    ``/{mount_point}/data/{path}``, inserting the ``/data/`` segment itself
    (verified against hvac 2.4.0). A value that already embeds the mount or
    the ``/data/`` API segment (``secret/data/foo``, ``kv/data/foo``,
    ``data/foo``) therefore double-resolves to ``secret/data/<mount>/data/foo``
    and 404s.

    The predicate is **specific** to that signature so it never trips on a
    logical segment legitimately named ``data`` deeper in the path: it
    matches only when the **first** path segment is ``data`` (``data/foo``)
    or the **second** is ``data`` (``<mount>/data/foo`` — covers
    ``secret/data/…`` and ``kv/data/…``). A path like
    ``targets/data-center-01/host`` (second segment ``data-center-01``) or
    ``vsphere/vcenter-a`` (second segment ``vcenter-a``) is accepted.
    """
    segments = secret_ref.split("/")
    if segments[0] == "data":
        return True
    return len(segments) >= 2 and segments[1] == "data"


def _require_secret_ref(target: BasicCredentialsTargetLike) -> str:
    """Return *target*'s stripped ``secret_ref`` or raise if unconfigured.

    The one **backend-agnostic** precondition — every credential backend
    needs a ref to resolve — so it runs in the shared loader before the
    scheme is split and the backend is dispatched. A target with
    ``secret_ref=None``, or a ``secret_ref`` of only whitespace (spaces,
    tabs, newlines), is unconfigured → :class:`VaultCredentialsReadError`.
    The stripped value is returned so trailing whitespace never slips into
    the scheme split or the downstream store read.

    Backend-specific guards (the operator-JWT carve-out, the Vault KV-v2
    API-path shape check) live in the resolved backend, not here — a
    non-Vault backend does not share them.
    """
    ref = (target.secret_ref or "").strip()
    if not ref:
        raise VaultCredentialsReadError(
            f"target {target.name!r} has no secret_ref configured; cannot resolve its credentials"
        )
    return ref


def secret_field_map_of(target: object) -> Mapping[str, str]:
    """Return *target*'s ``secret_field_map``, or an empty map (#3711).

    The map is ``{connector_field: source_field}``. Only a real target row
    (or its wire projection) carries it; a stub target built around some
    other secret ref has no such attribute and gets an empty map, so the
    map never applies to a secret that is not the target's own.
    """
    field_map = getattr(target, "secret_field_map", None)
    return field_map if isinstance(field_map, Mapping) else {}


def _field_map_for_read(target: BasicCredentialsTargetLike) -> Mapping[str, str]:
    """Return the map to apply to one read of *target*'s secret (#3711).

    The map is applied exactly once between the centre and a satellite
    runner. A ``wrapped:`` credential is brokered at the centre from the
    **mapped** view of the target's secret (``broker_wrapped_credential``
    reads through :func:`load_vault_secret_data`), so the runner that
    unwraps it gets the connector's view already and must not apply the
    map again. With two entries that chain, for example ``username ->
    host_login`` and ``guest_username -> username``, a second pass would
    give ``guest_username`` the host login. Every other ref (standing
    ``vault:`` / ``gsm:`` / schemeless) applies the target's own map.
    """
    ref = target.secret_ref
    if ref and parse_credential_scheme(ref.strip()) == WRAPPED_CREDENTIAL_SCHEME:
        return {}
    return secret_field_map_of(target)


def _apply_secret_field_map(
    secret_data: dict[str, object], field_map: Mapping[str, str]
) -> dict[str, object]:
    """Return *secret_data* as the connector should see it (#3711).

    For every ``connector_field -> source_field`` entry, the connector field
    takes the value of the source field: a read of ``X`` returns the
    secret's ``map.get(X, X)``. When the source field is missing, the
    connector field is missing too, so the connector reports it the same
    way it reports any missing field. Unmapped fields are left as they are.
    The input dict is not changed.
    """
    if not field_map:
        return secret_data
    view = dict(secret_data)
    for connector_field, source_field in field_map.items():
        if source_field in secret_data:
            view[connector_field] = secret_data[source_field]
        else:
            view.pop(connector_field, None)
    return view


def _extract_fields(
    secret_data: dict[str, object],
    fields: tuple[str, ...],
    *,
    target_name: str,
    secret_ref: str,
    field_map: Mapping[str, str],
) -> dict[str, str]:
    """Pull *fields* out of the secret data dict as a flat ``{field: str}``.

    A missing field raises :class:`VaultCredentialsReadError` naming the
    target + field + ``secret_ref`` — never a bare ``KeyError``. Present
    values run through :func:`strip_credential_value` (coerced to ``str``
    and surrounding-whitespace-stripped) so a numeric secret field
    round-trips as a string and a trailing newline — the most common
    secret-storage artifact — never reaches a vendor Basic-auth header or
    token-request body as a verbatim ``\n``.
    """
    credentials: dict[str, str] = {}
    for field in fields:
        if field not in secret_data:
            mapped = (
                f" (mapped to source field {field_map[field]!r} by the target's secret_field_map)"
                if field in field_map
                else ""
            )
            raise VaultCredentialsReadError(
                f"vault secret for target {target_name!r} (secret_ref={secret_ref!r}) "
                f"is missing required field {field!r}{mapped}"
            )
        credentials[field] = strip_credential_value(secret_data[field])
    return credentials


class VaultCredentialBackend:
    """The Vault KV-v2 credential backend — today's behaviour, unchanged.

    Registered under kind ``"vault"`` (and the schemeless default), so a
    schemeless ``targets/<id>`` ref and an explicit ``vault:targets/<id>``
    ref resolve through exactly this read. It owns the Vault-specific
    fail-closed guards:

    * API-path-shaped ``secret_ref`` — a value embedding the mount or the
      ``/data/`` API segment (``secret/data/…``, ``kv/data/…``,
      ``data/…``). hvac inserts ``/data/`` itself, so such a value
      silently double-resolves to a 404; reject it with an actionable
      error rather than guessing operator intent (no auto-stripping).
      This is a KV-v2 wire-format concern, so it stays on the Vault path
      only (AC #4).

    * empty ``operator.raw_jwt`` — the fail-closed system-call carve-out.
      Vault reads run **only** under an operator identity here (the locked
      Option A decision), so a system-initiated call has nothing to log in
      with and must error rather than silently fall back to a backplane
      identity. This precondition used to live in the shared loader
      (:func:`_resolve_and_load`), which made it fire for *every* backend —
      including one that has a deployment identity of its own and could
      have served the call (#2642). It now lives here, on the backend whose
      auth model actually requires it. The message and exception class are
      unchanged, and it still fires before any Vault network round-trip.
    """

    async def load_secret_data(
        self,
        secret_ref: str,
        operator: Operator,
        *,
        target_name: str,
        mount: str = DEFAULT_KV_MOUNT,
    ) -> dict[str, object]:
        """Read *secret_ref* as a KV-v2 secret under *operator*'s identity.

        Applies the operator-context and API-path guards, opens
        :func:`~meho_backplane.auth.vault.vault_client_for_operator`
        (JWT/OIDC login forwarding ``operator.raw_jwt``), reads the secret
        off the event loop (``to_thread_checked`` — hvac is synchronous; the
        block check of the running call runs right before the read),
        and structurally unwraps the nested ``data["data"]`` to the flat
        secret-field dict.
        """
        # System-initiated calls (topology scheduler, the legacy
        # connector ``execute()`` shims, and — unless a check-runner principal is configured, #2642
        # — the sensor runner) carry ``raw_jwt=""``. The readiness probe is
        # not among them: ``/ready`` runs registered backend probes and
        # never resolves a per-target ``secret_ref``, so it does not reach
        # this method. Vault's only auth model here is the
        # operator's JWT, so fail closed before any network round-trip
        # rather than reaching for a backplane identity.
        if not operator.raw_jwt:
            raise OperatorTokenRequiredError(
                "operator-context credential read requires an authenticated operator; "
                f"target={target_name!r} has no operator JWT (system-initiated calls "
                "cannot read per-target vendor credentials)"
            )
        if _is_api_path_shaped(secret_ref):
            raise VaultCredentialsReadError(
                f"target {target_name!r} has a KV-v2 API-path-shaped secret_ref "
                f"{secret_ref!r}; secret_ref must be the logical KV-v2 path relative "
                "to the mount (e.g. 'targets/<id>'). Drop the 'secret/data/' / "
                "'kv/data/' / 'data/' prefix — Vault adds the '/data/' segment for "
                "KV-v2 reads, so a prefixed value double-resolves to a 404."
            )

        if operator.check_runner_dispatch or _tenant_has_own_vault_role(operator):
            # The check runner reads for every tenant with one Vault login,
            # so each of its reads must stay inside the sensor's tenant. A
            # tenant with its own Vault login role gets the same check.
            _enforce_vault_tenant_scope(operator, mount=mount, path=secret_ref)

        async with vault_client_for_operator(operator) as client:
            # The block check of the running call runs right before the read.
            payload = await to_thread_checked(
                client.secrets.kv.v2.read_secret_version,
                path=secret_ref,
                mount_point=mount,
                raise_on_deleted_version=False,
            )
        record_caller_kv_read(operator, payload)

        return _structural_unwrap(payload, target_name=target_name)


class TargetSecretForbiddenError(hvac.exceptions.Forbidden):  # type: ignore[misc]  # hvac has no type stubs
    """Vault refuses to read the target's own ``secret_ref``.

    Raised by the shared loader when the KV-v2 read of ``target.secret_ref``
    answers "permission denied" (hvac ``Forbidden``). The dispatcher turns
    it into the ``connector_vault_forbidden`` answer about the target's own
    ref. A refusal of any other Vault path stays a plain hvac ``Forbidden``
    and gets an answer that names that path. The message never carries the
    Vault URL or the hvac text.

    It is a subclass of hvac ``Forbidden``, so every handler that lets a
    ``Forbidden`` pass, or catches one, does the same with this error.
    """

    def __init__(self, *, target_name: str, secret_ref: str) -> None:
        self.target_name = target_name
        self.secret_ref = secret_ref
        super().__init__(
            f"Vault refused to read secret_ref {secret_ref!r} of target {target_name!r}"
        )

    def __str__(self) -> str:
        # hvac's ``VaultError.__str__`` appends ", on <method> <url>".
        return str(self.args[0])


#: The Vault backend is stateless, so a single shared instance serves every
#: read. Registered at import time under ``"vault"``; ``vault_creds`` is
#: imported by every connector session module, so the kind is always
#: present before any credential resolution runs.
register_credential_backend("vault", VaultCredentialBackend())


@dataclasses.dataclass
class _ReadStep:
    """How far one read of a target's secret got: the secret and the fault if it fails now."""

    fault: SecretReadFault = "missing"
    kind: str = ""
    place: tuple[str, ...] = ()


async def _resolve_and_load(
    target: BasicCredentialsTargetLike,
    operator: Operator,
    *,
    mount: str,
) -> tuple[str, dict[str, object]]:
    """Resolve *target*'s ``secret_ref`` to its secret-field dict via dispatch.

    The shared backend-agnostic path both public loaders funnel through:

    1. Require a configured ``secret_ref``.
    2. Split the scheme — schemeless refs resolve through the deployment
       default (``config.credentialBackend`` / ``CREDENTIAL_BACKEND``,
       default ``vault``); an explicit ``<kind>:`` prefix selects that
       backend.
    3. Dispatch to the resolved backend (:class:`UnknownCredentialBackendError`
       on an unregistered kind) to read the store secret.

    The operator-context precondition is **not** here (#2642). It used to
    run first, fail-closing every system-initiated call before the scheme
    was even split — which is right for Vault (its only auth model is the
    operator's JWT) and wrong for a store MEHO can read under a deployment
    identity: on a ``credentialBackend=gsm`` install it blocked the SA-direct
    read that would have worked, so no Sensor could ever evaluate. Each
    backend now enforces its own precondition inside ``load_secret_data``,
    with its own (backend-named) error class.

    Returns ``(store_ref, secret_data)`` — the scheme-stripped store ref
    is handed back so the caller can name it in a missing-field error.
    """
    # The read notes how far it got: a good read clears only the errors of
    # the same resolved secret, and a failure keeps the fault of its step.
    step = _ReadStep()
    try:
        read = await _read_target_secret(target, operator, mount=mount, step=step)
    except BaseException as exc:
        # The place decides: every error that leaves this read is MEHO's own,
        # whatever its class (a probe does not store it as the target's).
        note_secret_read_failure(SecretReadFailure(exc, step.fault, step.kind, step.place))
        raise
    note_secret_read_success(kind=step.kind, place=step.place)
    return read


async def _read_target_secret(
    target: BasicCredentialsTargetLike,
    operator: Operator,
    *,
    mount: str,
    step: _ReadStep,
) -> tuple[str, dict[str, object]]:
    """The body of :func:`_resolve_and_load`; *step* follows each step."""
    ref = _require_secret_ref(target)
    # Resolve the deployment-default backend lazily: an explicit ``<kind>:``
    # ref (notably the satellite runner's single-use ``wrapped:`` token) never
    # consults ``get_settings()``, so the DB-free runner — which cannot build
    # the chassis ``Settings`` — resolves it. A schemeless ref keeps today's
    # behaviour and routes through ``config.credentialBackend``.
    scheme = parse_credential_scheme(ref)
    default_backend = scheme if scheme is not None else get_settings().credential_backend
    kind, store_ref = split_credential_ref(ref, default_backend=default_backend)
    # The place of the secret: a Vault mount and path, or the parsed Google one.
    step.kind, step.place = kind, (mount, store_ref) if kind == "vault" else (store_ref,)
    step.fault = "store_error"
    if kind == "gsm":
        # A target's own gsm: login is read only from an allowed project, as
        # a gsm: ref in a parameter is. Checked here, not in the backend, so
        # the readiness probe's own probe secret stays outside the rule.
        step.fault = "refused"
        check_gsm_target_ref(store_ref, target_name=target.name)
        # A path the parser refuses (no secret name) fails before any Google call.
        step.fault = "wrong_form"
        step.place = gsm_secret_place(store_ref, target_name=target.name)
    if kind == "vault" and operator.raw_jwt and not _is_api_path_shaped(store_ref):
        # The warning is for a read MEHO goes on to make: the store backend
        # refuses a call with no operator token and a path in the store's
        # API form first, and those reads write no folder warning.
        _warn_if_outside_tenant_folder(target, operator, store_ref=store_ref, mount=mount)
    step.fault = "unknown_kind"
    backend = resolve_credential_backend(kind)
    # With a token, the Vault backend refuses a path in the API form before
    # it calls the store. Without one it fails first for the missing token.
    api_form = kind == "vault" and bool(operator.raw_jwt) and _is_api_path_shaped(store_ref)
    step.fault = "wrong_form" if api_form else "store_error"
    try:
        secret_data = await backend.load_secret_data(
            store_ref, operator, target_name=target.name, mount=mount
        )
    except hvac.exceptions.InvalidPath as exc:
        raise TargetSecretNotFoundError(target_name=target.name, secret_ref=ref) from exc
    except hvac.exceptions.Forbidden as exc:
        raise TargetSecretForbiddenError(target_name=target.name, secret_ref=ref) from exc
    except requests.exceptions.RequestException as exc:
        raise TargetSecretReadFailedError(target_name=target.name, cause=exc) from exc
    return store_ref, secret_data


async def load_basic_credentials(
    target: BasicCredentialsTargetLike,
    operator: Operator,
    *,
    fields: tuple[str, ...] = DEFAULT_BASIC_CREDENTIAL_FIELDS,
    mount: str = DEFAULT_KV_MOUNT,
) -> dict[str, str]:
    """Read *target*'s basic credentials from Vault under *operator*'s identity.

    Opens :func:`~meho_backplane.auth.vault.vault_client_for_operator`
    (JWT/OIDC login forwarding ``operator.raw_jwt``), reads
    ``target.secret_ref`` as a KV-v2 secret off the event loop
    (``to_thread_checked`` — hvac is synchronous, matching
    ``vault/ops.py:295``), structurally unwraps the nested
    ``data["data"]``, and returns the requested *fields* as a flat
    ``{field: value}`` dict.

    Parameters
    ----------
    target
        The target whose ``secret_ref`` (a KV-v2 path string) holds the
        vendor credentials.
    operator
        The request-scoped operator. ``operator.raw_jwt`` is forwarded to
        Vault's JWT/OIDC auth method — the read happens under the
        operator's Vault Identity entity, giving per-operator RBAC and
        audit (the locked Option A decision).
    fields
        The credential field names to extract from the KV-v2 secret.
        Defaults to ``("username", "password")``. Every named field must
        be present in the secret or :class:`VaultCredentialsReadError` is
        raised.
    mount
        The KV-v2 mount point. Defaults to ``"secret"`` (the consumer
        convention); pass a different value only for a non-default mount.

    Returns
    -------
    dict[str, str]
        ``{field: value}`` for every name in *fields*. Values are coerced
        to ``str`` and surrounding-whitespace-stripped via
        :func:`strip_credential_value` so a numeric secret field
        round-trips as a string and a trailing newline never reaches a
        vendor Basic-auth header verbatim.

    Raises
    ------
    CredentialsReadError
        Read-phase failure. ``target.secret_ref`` is unset or a requested
        field is missing → :class:`VaultCredentialsReadError` (the shared
        loader's own errors keep the historical class). Otherwise the
        resolved backend's subclass: the Vault backend raises
        :class:`VaultCredentialsReadError` when ``operator.raw_jwt`` is
        empty (the fail-closed system-call carve-out) or the KV-v2 payload
        is malformed; a ``gsm:`` ref raises ``GcpSecretManagerReadError``.
        Never a bare ``KeyError``.
    meho_backplane.auth.vault.VaultClientError
        Login-phase failure raised by
        :func:`vault_client_for_operator` —
        :class:`~meho_backplane.auth.vault.VaultUnreachableError`
        (network/TLS) or
        :class:`~meho_backplane.auth.vault.VaultRoleDeniedError` (Vault
        rejected the JWT for the role). Propagated verbatim so callers
        can distinguish login-phase from read-phase failure.
    """
    # Scheme-dispatched resolution: the unset-secret_ref guard runs before
    # any backend is touched, then the ref's scheme (schemeless/``vault:``
    # → the Vault KV-v2 read) selects the backend. ``store_ref`` is the
    # scheme-stripped ref, named in a missing-field error.
    store_ref, secret_data = await _resolve_and_load(target, operator, mount=mount)
    field_map = _field_map_for_read(target)
    credentials = _extract_fields(
        _apply_secret_field_map(secret_data, field_map),
        fields,
        target_name=target.name,
        secret_ref=store_ref,
        field_map=field_map,
    )
    # Imported here: active_secrets imports the connectors package, which
    # imports this module.
    from meho_backplane.redaction.active_secrets import remember_target_secrets

    remember_target_secrets(target, credentials)

    # Log only non-secret attribution: target / host / the field *names*
    # requested — never a credential value. The returned dict is
    # ephemeral in-memory state and must not enter any log event,
    # OperationResult, or durable artifact.
    #
    # Resolve the logger per-call rather than from a module-level proxy:
    # the production `configure_logging` sets `cache_logger_on_first_use=
    # True`, so a cached module-level BoundLogger pins the processor list
    # it was built with and `structlog.testing.capture_logs` cannot reach
    # it (the no-secret-in-logs test relies on capture). Same precedent +
    # rationale as `meho_backplane.auth.rbac.require_role`.
    structlog.get_logger(__name__).info(
        "vault_basic_credentials_loaded",
        target=target.name,
        host=target.host,
        fields=list(fields),
    )
    return credentials


async def load_vault_secret_data(
    target: BasicCredentialsTargetLike,
    operator: Operator,
    *,
    mount: str = DEFAULT_KV_MOUNT,
) -> dict[str, object]:
    """Read *target*'s KV-v2 secret payload and return the raw data dict.

    Same operator-context Vault read, same fail-closed precondition
    guards, same structural unwrap as :func:`load_basic_credentials`,
    but **without** the named-field extraction — the caller is
    responsible for inspecting the returned dict and surfacing its own
    structured error when the payload shape is wrong. Used when the
    connector picks an upstream credential protocol by inspecting
    which fields the operator stored (e.g. the gh-rest connector's
    App-vs-PAT discriminator).

    The structured-log event carries only ``target`` / ``host`` and the
    **set of field names** present — never a credential value. The
    returned dict is ephemeral in-memory state and must not enter any
    log event, :class:`OperationResult`, or durable artifact.

    Raises the same two-phase error contract as
    :func:`load_basic_credentials`: login-phase failures propagate as
    :class:`~meho_backplane.auth.vault.VaultClientError` subclasses;
    read-phase precondition / unwrap failures raise
    :class:`VaultCredentialsReadError`.
    """
    _store_ref, raw_data = await _resolve_and_load(target, operator, mount=mount)
    secret_data = _apply_secret_field_map(raw_data, _field_map_for_read(target))
    # Imported here: active_secrets imports the connectors package, which
    # imports this module.
    from meho_backplane.redaction.active_secrets import remember_target_secrets

    remember_target_secrets(target, secret_data)

    # Log only the field-name set (no values). Sorted for a stable log
    # shape that diff-friendly observability tooling can pattern-match
    # without re-ordering noise.
    structlog.get_logger(__name__).info(
        "vault_secret_data_loaded",
        target=target.name,
        host=target.host,
        fields=sorted(secret_data.keys()),
    )
    return secret_data


async def missing_secret_field_map_sources(
    target: BasicCredentialsTargetLike,
    operator: Operator,
    *,
    mount: str = DEFAULT_KV_MOUNT,
) -> list[str]:
    """Return the mapped source fields *target*'s secret does not have (#3711).

    Reads the target's own secret (same read as the other loaders) and
    checks that every source field named in its ``secret_field_map`` is
    present. Returns the missing source field names, sorted; an empty list
    means the map is complete. A target with no map returns an empty list
    without reading the secret. Field names only: no value is returned or
    logged. Read errors propagate as in :func:`load_vault_secret_data`.
    """
    field_map = secret_field_map_of(target)
    if not field_map:
        return []
    _store_ref, secret_data = await _resolve_and_load(target, operator, mount=mount)
    return sorted({src for src in field_map.values() if src not in secret_data})


#: At most one folder warning per target per process in this many seconds.
_FOLDER_WARNING_INTERVAL_SECONDS = 3600.0

#: ``(tenant id, target id or name)`` -> monotonic time of the last warning.
_folder_warning_last: dict[tuple[str, str], float] = {}

#: Each of these ends a part of a path in the folder warning.
_FOLDER_WARNING_PART_BORDER = re.compile(r"[/\\%?#]+")


def _folder_warning_prefix(store_ref: str) -> str:
    """Cut *store_ref* to its first part for the folder warning.

    The path is split as it is stored, with no decoding. A slash, a
    backslash, a percent sign, a question mark and a number sign each end a
    part. ``targets/vc-01`` becomes ``targets/…`` and ``a%20b/c`` becomes
    ``a/…``. A path with one part becomes ``…``, so the log never holds the
    whole secret name.
    """
    parts = [p for p in _FOLDER_WARNING_PART_BORDER.split(store_ref.strip()) if p]
    return f"{parts[0]}/…" if len(parts) > 1 else "…"


def _warn_if_outside_tenant_folder(
    target: BasicCredentialsTargetLike,
    operator: Operator,
    *,
    store_ref: str,
    mount: str,
) -> None:
    """Log a warning when a target's own Vault path is outside the tenant's folder.

    Runs for the callers whose read is not refused for this reason: the
    check runner and a tenant with its own Vault login role are refused in
    :meth:`VaultCredentialBackend.load_secret_data`. The read goes on
    either way. The log line holds the target id and name, the tenant id and
    ``secret_ref_prefix`` (see :func:`_folder_warning_prefix`): the first
    part of the path, or only ``…`` for a path with one part. At most once
    per target per hour. Nothing reaches the answer, the trace or the audit row.
    Does nothing when the folder check is off. An error in this step is
    caught and never stops the read.
    """
    try:
        _log_outside_tenant_folder(target, operator, store_ref=store_ref, mount=mount)
    except Exception:
        return


def _log_outside_tenant_folder(
    target: BasicCredentialsTargetLike,
    operator: Operator,
    *,
    store_ref: str,
    mount: str,
) -> None:
    """Write the folder warning (the body of :func:`_warn_if_outside_tenant_folder`)."""
    if operator.check_runner_dispatch or _tenant_has_own_vault_role(operator):
        return
    from meho_backplane.connectors.vault.tenant_scope import outside_tenant_folder_reason

    reason = outside_tenant_folder_reason(
        operator.tenant_id, mount=mount, path=store_ref, read_only=True
    )
    if reason is None:
        return
    target_id = str(getattr(target, "id", "") or "")
    key = (str(operator.tenant_id), target_id or target.name)
    now = time.monotonic()
    last = _folder_warning_last.get(key)
    if last is not None and now - last < _FOLDER_WARNING_INTERVAL_SECONDS:
        return
    _folder_warning_last[key] = now
    structlog.get_logger(__name__).warning(
        "target_secret_ref_outside_tenant_folder",
        target_id=target_id,
        target_name=target.name,
        tenant_id=str(operator.tenant_id),
        secret_ref_prefix=_folder_warning_prefix(store_ref),
    )


def _tenant_has_own_vault_role(operator: Operator) -> bool:
    """Whether *operator*'s tenant has its own Vault login role (lazy import, see below)."""
    from meho_backplane.connectors.vault.tenant_scope import tenant_has_own_vault_role

    return tenant_has_own_vault_role(operator)


def _enforce_vault_tenant_scope(operator: Operator, *, mount: str, path: str) -> None:
    """Run the Vault tenant path check for one read.

    Imported here, not at module level: importing the ``vault`` connector
    package from this module would load the whole connector and its ops.
    """
    from meho_backplane.connectors.vault.tenant_scope import enforce_tenant_scope

    enforce_tenant_scope(operator, mount=mount, path=path, read_only=True)


def check_param_secret_ref(
    operator: Operator | None,
    secret_ref: str,
    *,
    param: str,
    mount: str = DEFAULT_KV_MOUNT,
) -> None:
    """Refuse a secret ref from the op params that the caller may not name.

    Runs before any store read, for every secret ref an operation takes
    from its params (not for the target's own ``secret_ref``). The ref
    resolves to a store the same way the loaders resolve it:

    * **Vault** (``vault:`` or a schemeless ref on a Vault install): the
      ``<mount>/<path>`` must pass the tenant path check
      (:func:`~meho_backplane.connectors.vault.tenant_scope.enforce_tenant_scope`):
      no ``.`` / ``..`` segment, no ``%`` and no backslash, with any prefix
      setting; and inside the caller's tenant prefix when one is set.
    * **Google Secret Manager** (``gsm:`` or a schemeless ref on a
      ``credentialBackend=gsm`` install): the project must be listed in
      ``GSM_PARAM_ALLOWED_PROJECTS``. An empty list refuses every one,
      because MEHO reads these secrets with its own Google identity. The
      same list limits a target's own ``gsm:`` login
      (:func:`~meho_backplane.connectors._shared.gsm_creds.check_gsm_target_ref`).
    * **Any other store kind** is refused.

    An empty ref passes: the read itself then fails with its own "no
    secret_ref" error. ``operator=None`` stands for the system operator
    (the SSH connectors' probe path), which has no tenant to check.

    Raises :class:`SecretRefScopeError` naming *param*.
    """
    from meho_backplane.connectors.vault.tenant_scope import VaultTenantScopeError

    ref = secret_ref.strip()
    if not ref:
        return
    scheme = parse_credential_scheme(ref)
    default_backend = scheme if scheme is not None else get_settings().credential_backend
    kind, store_ref = split_credential_ref(ref, default_backend=default_backend)
    if kind == "vault":
        if operator is None:
            return
        try:
            _enforce_vault_tenant_scope(operator, mount=mount, path=store_ref)
        except VaultTenantScopeError as exc:
            raise SecretRefScopeError(param=param, secret_ref=ref, reason=exc.reason) from exc
        return
    if kind == "gsm":
        if is_gsm_project_allowed(gsm_project_of(store_ref)):
            return
        raise SecretRefScopeError(
            param=param,
            secret_ref=ref,
            reason=f"the Google Cloud project is not listed in {ALLOWED_PROJECTS_SETTING}",
        )
    raise SecretRefScopeError(
        param=param,
        secret_ref=ref,
        reason=f"a {kind!r} secret cannot be named in a parameter",
    )


async def load_param_secret_data(
    target: BasicCredentialsTargetLike,
    operator: Operator,
    *,
    param: str,
    mount: str = DEFAULT_KV_MOUNT,
) -> dict[str, object]:
    """Read a secret whose ref came from the op param *param* (#3864).

    Same read as :func:`load_vault_secret_data`; *target* carries the ref.
    When Vault refuses, cannot serve, or cannot be reached for the read (an
    hvac ``VaultError`` such as ``Forbidden`` or ``InvalidPath``, a Vault
    login error, or a ``requests`` transport error such as
    ``ConnectionError`` or ``Timeout`` raised by the read itself), this
    raises :class:`SecretRefReadError` naming *param*. The dispatcher turns
    that into a ``vault_credentials_read_error`` result, so the failure is
    never reported as a problem with the target's own ``secret_ref``.

    The transport errors matter: the login phase already maps them to
    :class:`VaultClientError`, but the read phase does not, and their
    message carries the request URL and so the full secret path.

    Before the read, :func:`check_param_secret_ref` checks the ref; a ref
    the caller may not name raises :class:`SecretRefScopeError`.
    """
    check_param_secret_ref(operator, target.secret_ref or "", param=param, mount=mount)
    try:
        return await load_vault_secret_data(target, operator, mount=mount)
    except (
        TargetSecretNotFoundError,
        TargetSecretForbiddenError,
        TargetSecretReadFailedError,
    ) as exc:
        # The ref came from a param, not from the target: report it as a
        # param read error, with the hvac or requests class as its cause.
        cause = exc.__cause__ if exc.__cause__ is not None else exc
        raise SecretRefReadError(
            param=param, secret_ref=target.secret_ref or "", cause=cause
        ) from cause
    except (
        hvac.exceptions.VaultError,
        VaultClientError,
        requests.exceptions.RequestException,
    ) as exc:
        raise SecretRefReadError(
            param=param, secret_ref=target.secret_ref or "", cause=exc
        ) from exc
