# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Param validation + canonical hashing + policy gate for the G0.6 dispatcher.

Three small responsibilities the dispatcher (T5, #396) consults per
call:

* :func:`compute_audit_params_hash` / :func:`compute_params_hash` --
  keyed hashes (HMAC-SHA256 with a server key) over canonicalised
  params. The audit hash goes on audit records; it leaves secret-named
  values out, so two calls with the same other values get the same
  hash. The approval hash covers every value; an approval request
  stores it and checks it again before the approved call runs.
  :func:`params_hash_matches` does that check.
* :func:`validate_params` -- jsonschema 2020-12 (OpenAPI 3.1
  compatible) validation. Returns a list of structured error dicts;
  empty list = valid.
* :func:`policy_gate` -- G11.2-T3 per-(principal, op, target) verdict
  resolution: effective = user-role-allows ∩ agent-permission ∩
  op-requirement. Returns the three-state
  :class:`~meho_backplane.db.models.PermissionVerdict` so the
  dispatcher can handle ``auto-execute``, ``needs-approval``, and
  ``deny`` paths distinctly. G7 / G10 will extend the gate further
  without re-touching every dispatch call site.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
from collections.abc import Callable
from typing import TYPE_CHECKING, Any, Final, Literal

import structlog
from jsonschema import Draft202012Validator
from referencing.exceptions import Unresolvable
from sqlalchemy import select

from meho_backplane.auth.delegation import resolve_actor_sub
from meho_backplane.auth.operator import Operator, is_human_principal
from meho_backplane.broadcast.events import scrub_secret_named_values
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import EndpointDescriptor, PermissionVerdict
from meho_backplane.operations._errors import _sanitize_free_text
from meho_backplane.operations._param_errors import describe_violation
from meho_backplane.operations.param_text_rule import nul_character_errors
from meho_backplane.operations.role_floors import (
    asks_for_change,
    reader_change_denial,
    requester_change_denial,
    requester_check_denial,
)
from meho_backplane.policy.stamp import RuleStamp, forget_rule, keep_rule
from meho_backplane.settings import get_settings

if TYPE_CHECKING:
    from meho_backplane.operations.approval_queue import ApprovePolicy
    from meho_backplane.operations.call_level import LevelInForce
    from meho_backplane.operations.decide_call import CallDecision, CallFacts, PolicyDocuments

# Read-class HTTP verbs.
_READ_METHODS: Final[frozenset[str]] = frozenset({"GET", "HEAD"})

_log = structlog.get_logger(__name__)

__all__ = [
    "CREDENTIAL_WAIT_NOTE",
    "TOKEN_CALL_WAIT",
    "InstallKeyMissingError",
    "InvalidOpSchemaError",
    "ParamsCheck",
    "compute_address_mark",
    "compute_audit_digest_hash",
    "compute_audit_params_hash",
    "compute_params_hash",
    "compute_value_fingerprint",
    "derive_install_key",
    "derive_server_key",
    "gate_decision",
    "ingested_schema_for_validation",
    "params_check_errors",
    "params_errors",
    "params_hash_candidates",
    "params_hash_matches",
    "params_problem",
    "policy_gate",
    "register_params_check",
    "validate_params",
    "waits_only_for_token_call",
    "warn_if_params_hash_key_missing",
]

#: A check of one op's params that its JSON schema cannot express. It gets
#: the params and returns the entry of :func:`params_problem` for the first
#: problem, or ``None`` when the params pass. It must not do I/O.
ParamsCheck = Callable[[dict[str, Any]], dict[str, Any] | None]

_PARAMS_CHECKS: dict[str, ParamsCheck] = {}

#: Label for the key derivation in :func:`_params_hash_key`. It keeps this
#: key different from any other key made from the same secret.
_PARAMS_HASH_KEY_LABEL: Final[bytes] = b"meho-params-hash-key-v1"

#: Prefix for :func:`compute_audit_digest_hash`, so its output never equals a
#: params hash of the same text.
_DIGEST_HASH_PREFIX: Final[bytes] = b"meho-audit-digest-v1\x00"

#: Prefix for :func:`compute_value_fingerprint`, so a value's fingerprint never
#: equals a params hash or a digest hash of the same bytes.
_VALUE_FINGERPRINT_PREFIX: Final[bytes] = b"meho-secret-value-v1\x00"

#: The value of ``proposed_effect["waits_because"]`` on a request that waits
#: only because a person sent a ``caution`` call with a token (#3980). The
#: same person may approve such a request with a click in the web interface
#: (:func:`~meho_backplane.operations.approval_queue._check_self_approval`).
TOKEN_CALL_WAIT: Final[str] = "token_call"


class InstallKeyMissingError(RuntimeError):
    """``PARAMS_HASH_KEY`` is not set, so :func:`derive_install_key` has no key."""

    def __init__(self) -> None:
        super().__init__("PARAMS_HASH_KEY is not set")


class InvalidOpSchemaError(Exception):
    """The stored ``parameter_schema`` itself is broken — not the params.

    Raised by :func:`validate_params` when jsonschema's reference
    machinery cannot resolve a ``$ref`` inside the descriptor's stored
    schema (``referencing.exceptions.Unresolvable`` —
    ``PointerToNowhere`` / ``NoSuchAnchor``). The classic producer is a
    descriptor ingested before #3095's component bundling: its body
    schema carries ``$ref: "#/components/schemas/X"`` but ``X`` was
    never materialized into the stored document, so *no* input could
    ever validate. Callers map this to a structured
    ``invalid_op_schema`` error (the descriptor is at fault; the
    caller's params were never judged) instead of letting the
    referencing error escape as an HTTP 500.

    ``missing_ref`` carries the offending ``$ref`` in the spelling a
    spec author would recognise (``#/...``).
    """

    def __init__(self, missing_ref: str) -> None:
        self.missing_ref = missing_ref
        super().__init__(f"stored parameter_schema contains an unresolvable $ref: {missing_ref}")


def _canonical_params(params: Any) -> bytes:
    """Return the canonical JSON bytes of *params* that every params hash covers.

    ``json.dumps(..., sort_keys=True, default=str, separators=(",", ":"))``.
    ``default=str`` covers non-JSON natives (e.g. :class:`datetime` or
    :class:`uuid.UUID`) the caller may slip in without forcing every call
    site to pre-stringify them.
    """
    return json.dumps(params, sort_keys=True, default=str, separators=(",", ":")).encode("utf-8")


def _derive_key(source: str) -> bytes:
    return hmac.new(_PARAMS_HASH_KEY_LABEL, source.encode("utf-8"), hashlib.sha256).digest()


def _params_hash_key() -> bytes:
    """Return the server key for the params hashes and value fingerprints.

    The key is HMAC-SHA256 of ``PARAMS_HASH_KEY`` under
    :data:`_PARAMS_HASH_KEY_LABEL`. ``PARAMS_HASH_KEY`` is a secret of its
    own (the Helm chart makes it once, in ``<release>-core-params-hash``), so
    a new database password leaves the key, and every hash and fingerprint,
    as it is. Every pod of an install gets the same key, so hashes stay
    comparable inside the install. The key is never stored or sent anywhere.

    Without ``PARAMS_HASH_KEY`` the key comes from ``DATABASE_URL`` instead
    (:func:`_database_url_key`), and it changes when ``DATABASE_URL`` changes.
    """
    own_key = get_settings().params_hash_key
    if own_key:
        return _derive_key(own_key)
    return _database_url_key()


def _database_url_key() -> bytes:
    """The key made from ``DATABASE_URL``: the key without ``PARAMS_HASH_KEY``."""
    return _derive_key(get_settings().database_url)


def derive_install_key(label: bytes) -> bytes:
    """Return a key of this install for one purpose, named by *label*.

    The key is HMAC-SHA256 of *label* under the key made from
    ``PARAMS_HASH_KEY``, so every pod of an install gets the same key and
    no two labels share one. The first-start destination check uses it
    (:mod:`meho_backplane.first_start`).

    It needs ``PARAMS_HASH_KEY``: it never uses the key made from
    ``DATABASE_URL``. Without ``PARAMS_HASH_KEY`` it raises
    :class:`InstallKeyMissingError`.
    """
    own_key = get_settings().params_hash_key
    if not own_key:
        raise InstallKeyMissingError
    return hmac.new(_derive_key(own_key), label, hashlib.sha256).digest()


def derive_server_key(label: bytes) -> bytes:
    """Return a server key for one purpose, named by *label*.

    Like :func:`derive_install_key`, but it never raises: without
    ``PARAMS_HASH_KEY`` it uses the key made from ``DATABASE_URL``, as the
    params hashes do. The MCP session ids use it
    (:mod:`meho_backplane.mcp.session_binding`).
    """
    return hmac.new(_params_hash_key(), label, hashlib.sha256).digest()


def warn_if_params_hash_key_missing(params_hash_key: str) -> bool:
    """Log one warning when *params_hash_key* is empty; return whether it is set.

    Called at start with ``settings.params_hash_key``. MEHO still starts:
    the params hashes then use the key made from ``DATABASE_URL``, and the
    first-start destination check does not run.
    """
    if params_hash_key:
        return True
    _log.warning(
        "params_hash_key_missing",
        reason=(
            "PARAMS_HASH_KEY is not set; params hashes use a key made from "
            "DATABASE_URL, and the first-start destination check does not run"
        ),
    )
    return False


def _keyed_params_hash(params: Any) -> str:
    """HMAC-SHA256 hex digest of the canonical *params* under the server key."""
    return hmac.new(_params_hash_key(), _canonical_params(params), hashlib.sha256).hexdigest()


def compute_params_hash(params: dict[str, Any]) -> str:
    """Return the keyed hash that ties an approval request to the exact call.

    HMAC-SHA256 under the server key (:func:`_params_hash_key`) over the
    canonical JSON of *params*, with every value included. The approval
    queue stores it on the request and checks it again before the approved
    call runs (:func:`params_hash_matches`), so a call that differs in any
    value, a secret value too, does not match. Without the server key the
    hash cannot be computed again from the params.

    For a hash that is only written to an audit record, use
    :func:`compute_audit_params_hash`.
    """
    return _keyed_params_hash(params)


def compute_audit_params_hash(params: Any) -> str:
    """Return the keyed hash written to audit records as ``params_hash``.

    Like :func:`compute_params_hash`, but every secret-named value is
    replaced with a fixed marker first. The name check and the value rule
    are the ones the broadcast params scrub and the approval preview use
    (:func:`~meho_backplane.broadcast.events.scrub_secret_named_values`):
    ``password``, ``client_secret``, ``api_key`` and similar names. So the
    hash covers the parameter names and the other values only: two calls
    with the same other values get the same hash, whatever their secret
    values are. For params without secret-named values it equals
    :func:`compute_params_hash`.

    Two dispatches with the same params land the same hash, which
    correlates retries, composite sub-calls and reruns without storing the
    params on the audit row.
    """
    masked, _secret_found = scrub_secret_named_values(params)
    return _keyed_params_hash(masked)


def compute_audit_digest_hash(value: str) -> str:
    """Return the keyed hash an audit record stores in place of *value*.

    For values that are computed from a call's params elsewhere, where the
    params themselves are not at hand: the satellite runner's params digest,
    its effect chain ``record_hash`` and the work item's signature. The audit
    row stores HMAC-SHA256 under the server key (with its own prefix)
    instead, so the stored value cannot be computed again from the params
    without the server key. Equal values still give equal hashes inside one
    install.
    """
    message = _DIGEST_HASH_PREFIX + value.encode("utf-8")
    return hmac.new(_params_hash_key(), message, hashlib.sha256).hexdigest()


def compute_value_fingerprint(value: bytes) -> str:
    """Return the keyed fingerprint an answer carries in place of a secret value.

    For an operation that moves or stages a secret value and must say which
    value it was without showing it: the secret broker and the Kubernetes
    kubeconfig read. HMAC-SHA256 under the server key, with its own prefix,
    over the exact bytes. Equal values give equal fingerprints inside one
    install, so an auditor can match two rows that carried the same value.
    Without the server key the fingerprint cannot be computed again from a
    value, so a stored fingerprint tells nothing about a short or common
    value.
    """
    message = _VALUE_FINGERPRINT_PREFIX + value
    return hmac.new(_params_hash_key(), message, hashlib.sha256).hexdigest()


#: Prefix for :func:`compute_address_mark`, so a mark never equals another
#: keyed hash of the same text.
_ADDRESS_MARK_PREFIX: Final[bytes] = b"meho-spec-address-v1\x00"


#: The work factor of :func:`compute_address_mark` (scrypt: 16 MiB of memory,
#: a few tens of milliseconds per mark), so a guess at a left-out password
#: costs as much to test as one mark.
_ADDRESS_MARK_SCRYPT_N: Final[int] = 2**14


def compute_address_mark(left_out: str) -> str:
    """Return the mark that stands for the left-out parts of an import address.

    The left-out parts can hold a password, so the mark comes from scrypt, a
    slow function made for passwords, with the server key
    (:func:`_params_hash_key`) and its own prefix as the salt. It is 16 hex
    characters long. Every pod of an install gets the same mark for the same
    text, and another key gives another mark. Without the server key the
    left-out text cannot be checked against a mark.

    The key is the one :func:`_params_hash_key` gives, read from the same two
    variables (``PARAMS_HASH_KEY``, else ``DATABASE_URL``) without the other
    settings, so a database upgrade with only those variables can make marks.
    """
    own_key = os.environ.get("PARAMS_HASH_KEY", "").strip()
    key = _derive_key(own_key or os.environ["DATABASE_URL"])
    return hashlib.scrypt(
        left_out.encode("utf-8"),
        salt=_ADDRESS_MARK_PREFIX + key,
        n=_ADDRESS_MARK_SCRYPT_N,
        r=8,
        p=1,
        dklen=8,
    ).hex()


def _unkeyed_params_hash(params: dict[str, Any]) -> str:
    """The plain SHA-256 that approval requests stored before the keyed hash.

    Only compared, never stored again: see :func:`params_hash_candidates`.
    """
    return hashlib.sha256(_canonical_params(params)).hexdigest()


def params_hash_candidates(params: dict[str, Any]) -> tuple[str, ...]:
    """Return the hashes an approval request for *params* can carry.

    The keyed :func:`compute_params_hash` first. With ``PARAMS_HASH_KEY`` set,
    then the keyed hash under the key made from ``DATABASE_URL``: a request
    made before ``PARAMS_HASH_KEY`` was set carries that one. Last the plain
    SHA-256 that earlier versions stored. Accepting these keeps such a
    request usable. All of them cover every value, so the check is as strict
    as with the first one alone.
    """
    candidates = [compute_params_hash(params)]
    if get_settings().params_hash_key:
        older = hmac.new(_database_url_key(), _canonical_params(params), hashlib.sha256)
        candidates.append(older.hexdigest())
    candidates.append(_unkeyed_params_hash(params))
    return tuple(candidates)


def params_hash_matches(params: dict[str, Any], stored: str) -> bool:
    """True when *stored* (an approval request's ``params_hash``) is a hash of *params*.

    Accepts any value from :func:`params_hash_candidates`.
    """
    stored_bytes = stored.encode("utf-8")
    return any(
        hmac.compare_digest(stored_bytes, candidate.encode("utf-8"))
        for candidate in params_hash_candidates(params)
    )


def validate_params(
    parameter_schema: dict[str, Any],
    params: dict[str, Any],
    *,
    stored: bool = False,
) -> list[dict[str, Any]]:
    """Validate *params* against *parameter_schema* via JSON Schema 2020-12.

    Returns a list of validation-error dicts (``[]`` on success), one
    per violation. Each entry carries ``path`` (JSON path of the bad
    spot), ``validator`` (the failed schema keyword), ``expected`` (what
    the schema wants there) and ``remediation`` (a short fixed hint),
    built by :func:`~meho_backplane.operations._param_errors.describe_violation`
    (#3669). No entry carries the rejected value: jsonschema's own
    ``message`` quotes it, so it is not used. The list is not capped
    here; :func:`~meho_backplane.operations._errors.result_invalid_params`
    caps what reaches the envelope.

    With *stored* (the entries are stored, as for a call that runs after an
    approval), each map key the caller sent is named by its place
    (``<key 2>``), except a top-level name the schema declares.

    One rule comes first, also for an operation without a schema: a text or
    a key name with a NUL character is refused, because the database cannot
    store it (:mod:`~meho_backplane.operations.param_text_rule`). Its
    entries are then the whole list: the schema is not checked.

    Empty / missing schemas validate everything else as ok -- typed ops
    registered without a parameter_schema (or with ``{}``) accept any
    params; the dispatcher is permissive at the schema layer when the
    descriptor itself is.

    Raises:
        InvalidOpSchemaError: The stored schema carries a ``$ref`` the
            validator cannot resolve within the schema document
            (#3095). The fault is the descriptor's, not the caller's,
            so it is a distinct typed exception rather than an entry in
            the returned (caller-attributed) error list. Surfaces
            lazily — jsonschema resolves refs while validating — which
            is why the ``iter_errors`` loop sits inside the guard.
    """
    declared = parameter_schema.get("properties") if parameter_schema else None
    fields = frozenset(declared) if isinstance(declared, dict) else frozenset()
    unstorable = nul_character_errors(params, stored=stored, fields=fields)
    if unstorable:
        return unstorable
    if not parameter_schema:
        return []
    out: list[dict[str, Any]] = []
    try:
        validator = Draft202012Validator(parameter_schema)
        if stored:
            out.extend(
                describe_violation(err, sent=params, fields=fields)
                for err in validator.iter_errors(params)
            )
        else:
            out.extend(describe_violation(err) for err in validator.iter_errors(params))
    except Unresolvable as exc:
        pointer = str(exc.ref)
        missing_ref = f"#{pointer}" if pointer.startswith("/") else pointer
        raise InvalidOpSchemaError(missing_ref) from exc
    return out


def register_params_check(op_id: str, check: ParamsCheck) -> None:
    """Register *check* for *op_id*.

    The dispatcher runs it right after the schema check, on every call of the
    op: before the policy gate, so before the call can wait for approval. A
    problem is refused as ``invalid_params`` and nothing is stored.
    ``preview_operation`` runs the same check. A connector registers its check
    at import time, next to its preview builder.
    """
    _PARAMS_CHECKS[op_id] = check


def params_problem(path: str, expected: str, remediation: str) -> dict[str, Any]:
    """One ``validation_errors`` entry for a problem a params check found.

    Same keys as :func:`~meho_backplane.operations._param_errors.describe_violation`;
    the ``validator`` is ``params_check``. No field carries the rejected value.
    """
    return {
        "path": _sanitize_free_text(path),
        "validator": "params_check",
        "expected": _sanitize_free_text(expected),
        "remediation": _sanitize_free_text(remediation),
    }


def params_check_errors(op_id: str, params: dict[str, Any]) -> list[dict[str, Any]]:
    """The entries of the registered check of *op_id* for *params*; ``[]`` without one."""
    check = _PARAMS_CHECKS.get(op_id)
    if check is None:
        return []
    problem = check(params)
    return [] if problem is None else [problem]


def params_errors(
    op_id: str, params: dict[str, Any], schema_errors: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    """The ``validation_errors`` of one call: the schema's, then the op's own check.

    The check runs when the schema passes. It also runs when every schema
    error is a ``maxLength`` error: then each value has the right type, and
    the check may say the same limit in plainer words (``linux.script.run``
    counts bytes, the schema counts characters). A check problem replaces the
    schema error on the same field; other schema errors stay.
    """
    if not schema_errors:
        return params_check_errors(op_id, params)
    if any(err["validator"] != "maxLength" for err in schema_errors):
        return schema_errors
    problems = params_check_errors(op_id, params)
    covered = {f"$.{problem['path']}" for problem in problems}
    return problems + [err for err in schema_errors if err["path"] not in covered]


def ingested_schema_for_validation(parameter_schema: dict[str, Any]) -> dict[str, Any]:
    """Return *parameter_schema* strengthened to reject undeclared params.

    Fail-closed dispatch backstop (#293 / security review S05) for
    ``source_kind='ingested'`` descriptors. The OpenAPI ingester now emits
    ``additionalProperties: false`` on every built schema
    (:func:`~meho_backplane.operations.ingest.openapi._build_parameter_schema`),
    but a descriptor persisted before that fix carries no such clause, so
    :func:`validate_params` -- JSON Schema 2020-12, which defaults
    ``additionalProperties`` to ``true`` -- would accept a param the op
    never declared and let the dispatcher forward it verbatim onto the
    vendor query string. Applying the clause at the dispatch seam closes
    that window for already-ingested connectors without a re-ingest, and
    produces the *same* ``invalid_params`` error shape (``validator ==
    "additionalProperties"``) a freshly-ingested strict descriptor does.

    A no-op when the schema already declares ``additionalProperties`` (a
    post-fix descriptor, or one an operator deliberately widened) or is
    not an object schema with declared ``properties`` (an empty ``{}``
    descriptor stays permissive, matching :func:`validate_params`). The
    returned mapping is a shallow copy -- the stored descriptor's JSON
    column is never mutated, and the nested ``properties`` /
    ``components`` are shared by reference (``additionalProperties: false``
    constrains only the top-level instance keys, so nested body/object
    fields stay unconstrained).
    """
    if not isinstance(parameter_schema, dict):
        return parameter_schema
    if "properties" not in parameter_schema:
        return parameter_schema
    if "additionalProperties" in parameter_schema:
        return parameter_schema
    return {**parameter_schema, "additionalProperties": False}


def _is_mutating(descriptor: EndpointDescriptor) -> bool:
    """Whether *descriptor* names a mutating (non-read) operation.

    Grounded in the fields the repo already carries — no invented column:

    * an ingested op declares an HTTP ``method``; it is read-class iff the
      verb is in :data:`_READ_METHODS` (``GET`` / ``HEAD``), mutating
      otherwise (``POST`` / ``PUT`` / ``PATCH`` / ``DELETE``);
    * a typed / composite op carries no ``method``, so its curated
      ``safety_level`` stands in — a ``safe`` typed op is a read, a
      ``caution`` / ``dangerous`` one is a write by convention.
    """
    method = descriptor.method
    if method:
        return method.upper() not in _READ_METHODS
    return descriptor.safety_level != "safe"


async def _null_target_park_hint(
    *,
    operator: Operator,
    descriptor: EndpointDescriptor,
    target: Any,
    connector_id: str,
) -> str | None:
    """Return the #3349 null-target loud-hint for a parking dispatch, or None.

    Fail-open — a diagnostic must never block a dispatch, so any lookup
    error is swallowed after logging.
    """
    from meho_backplane.operations.service_grants import null_target_only_park_hint

    try:
        sessionmaker = get_sessionmaker()
        async with sessionmaker() as session:
            return await null_target_only_park_hint(
                session,
                tenant_id=operator.tenant_id,
                principal_sub=operator.sub,
                op_id=descriptor.op_id,
                connector_id=connector_id,
                target_id=getattr(target, "id", None),
            )
    except Exception:
        _log.exception("policy_gate_null_target_hint_failed", operator_sub=operator.sub)
        return None


#: The end of the wait reason of a call that reads, writes or makes a credential.
CREDENTIAL_WAIT_NOTE = (
    "the operation reads, writes or makes a credential, so no standing grant, no agent "
    "grant and no run approval covers it; a person approves each call"
)


async def _grant_or_run_approval(
    *,
    operator: Operator,
    descriptor: EndpointDescriptor,
    target: Any,
    connector_id: str,
    target_id_str: str | None,
    preview_hash: str | None,
    params: dict[str, Any] | None,
    decide_only: bool,
    level: str,
    policy: ApprovePolicy,
    refused: list[str] | None = None,
) -> tuple[Literal["standing_grant", "run_approval"], str] | None:
    """A live standing grant or run approval that covers the call: its kind and a reason.

    *level* is the level in force the policy gate decided with, and *policy*
    the policy files it decided with; the run approval's cover asks the
    approve rule with both. *refused* gets the wait reason's words for each
    run approval that lists the call but does not cover it.
    """
    from meho_backplane.operations.run_approval_gate import consult_and_record_run_approval
    from meho_backplane.operations.service_grants import consult_and_record_grant

    grant_id = await consult_and_record_grant(
        operator=operator,
        descriptor=descriptor,
        target=target,
        connector_id=connector_id,
        record=not decide_only,
    )
    if grant_id is not None and not decide_only:
        _log.info(
            "policy_gate_standing_grant_auto_approved",
            operator_sub=operator.sub,
            principal_kind=operator.principal_kind.value,
            tenant_id=str(operator.tenant_id),
            op_id=descriptor.op_id,
            safety_level=descriptor.safety_level,
            target_id=target_id_str,
            grant_id=str(grant_id),
        )
    if grant_id is not None:
        return "standing_grant", f"standing grant {grant_id} covers this call"

    # #4126: a person approved the operation list of this run once.
    run_approval_id = await consult_and_record_run_approval(
        operator=operator,
        descriptor=descriptor,
        target=target,
        connector_id=connector_id,
        level=level,
        policy=policy,
        refused=refused,
        record=not decide_only,
    )
    if run_approval_id is not None:
        return "run_approval", f"run approval {run_approval_id} covers this call"
    return None


def waits_only_for_token_call(operator: Operator, descriptor: EndpointDescriptor) -> bool:
    """True when a person's call waits only because it came with a token (#3980).

    That is a ``caution`` operation not marked ``requires_approval``, sent by
    a person (not an agent, not a service) outside the web interface, and not
    as part of a hosted agent run. In the web interface the same call would
    run at once. The park stamps :data:`TOKEN_CALL_WAIT` on such a request.
    """
    return (
        is_human_principal(operator)
        and not operator.web_session
        and resolve_actor_sub() is None
        and descriptor.safety_level == "caution"
        and not descriptor.requires_approval
    )


async def _service_read_scope_denial(*, operator: Operator, target: Any) -> str | None:
    """The #4992 read-scope refusal for a service principal, or ``None``.

    Runs for a call that would otherwise run at once, also for a read that
    a standing grant or a run approval covers
    (:func:`~meho_backplane.operations.decide_call._read_scope_refusal`).
    A person can limit a service principal's reads to named targets; a call on a
    target outside that list (or without a target, when the scope has no
    "no target" entry) is denied. A principal without a scope is not
    limited. Reads one row, writes nothing.
    """
    from meho_backplane.operations.service_read_scopes import read_scope_denial

    return await read_scope_denial(operator=operator, target=target)


async def _reader_change_denial(
    operator: Operator, descriptor: EndpointDescriptor, params: dict[str, Any] | None
) -> str | None:
    """Why a caller with the Reader role may not ask for this call, or ``None``.

    See :func:`~meho_backplane.operations.role_floors.reader_change_denial`.
    It holds for every kind of login, so the call is ``DENY`` before an
    approval request or its preview is built. In a run after an approval,
    a step that asks for a change is also refused when the Reader's agent
    asked for the run
    (:func:`~meho_backplane.operations.role_floors.requester_change_denial`).
    """
    denial = await reader_change_denial(
        operator, descriptor, params
    ) or await requester_change_denial(descriptor, params)
    if denial is not None:
        _log.info(
            "policy_gate_reader_change_denied",
            operator_sub=operator.sub,
            principal_kind=operator.principal_kind.value,
            tenant_id=str(operator.tenant_id),
            op_id=descriptor.op_id,
            safety_level=descriptor.safety_level,
        )
    return denial


def _requester_denial(
    operator: Operator, descriptor: EndpointDescriptor, params: dict[str, Any] | None
) -> str | None:
    """Why *operator* may not ask for this call at all, or ``None``.

    The op's requester check
    (:func:`~meho_backplane.operations.role_floors.register_requester_check`)
    holds for every kind of login, so a refused call is ``DENY`` before any
    approval request or preview is built.
    """
    denial = requester_check_denial(descriptor.op_id, operator, params or {})
    if denial is not None:
        _log.info(
            "policy_gate_requester_denied",
            operator_sub=operator.sub,
            principal_kind=operator.principal_kind.value,
            tenant_id=str(operator.tenant_id),
            op_id=descriptor.op_id,
        )
    return denial


#: One plain sentence for each refusal that comes before the policy model.
REFUSALS_BEFORE_MODEL: Final[dict[str, str]] = {
    "agent_revoked": "the agent login is revoked in MEHO",
    "reader_change": "a caller with the Reader role may not ask for a change",
    "requester_check": "the operation's own check refuses who asks for this call",
    "mcp_profile": "the MCP profile of the session refuses this call",
    "step_not_available": (
        "a step of the call has an operation that the tenant may not use, so it is not sent"
    ),
}


def refused_before_model_rule(rule_id: str) -> RuleStamp:
    """The rule ``gate:<rule_id>`` of a refusal before the policy model, for the audit row."""
    return RuleStamp(
        source="gate",
        rule_id=rule_id,
        text=REFUSALS_BEFORE_MODEL[rule_id],
        decided=True,
        verdict="deny",
    )


def _refused_before_model(rule_id: str, reason: str) -> CallDecision:
    """Refuse a call before the policy model, and keep the rule ``gate:<rule_id>`` for the row."""
    from meho_backplane.operations.decide_call import CallDecision

    keep_rule(refused_before_model_rule(rule_id))
    return CallDecision(PermissionVerdict.DENY, reason, f"gate:{rule_id}", None)


async def policy_gate(
    *,
    operator: Operator,
    descriptor: EndpointDescriptor,
    target: Any,
    connector_id: str | None = None,
    preview_hash: str | None = None,
    params: dict[str, Any] | None = None,
    decide_only: bool = False,
    documents: PolicyDocuments | None = None,
    level: LevelInForce | None = None,
) -> tuple[PermissionVerdict, str | None]:
    """The one policy gate of every call: run at once, wait for a person, or refuse.

    Returns ``(verdict, reason_or_None)``:
    :attr:`~meho_backplane.db.models.PermissionVerdict.AUTO_EXECUTE` (run),
    :attr:`~meho_backplane.db.models.PermissionVerdict.NEEDS_APPROVAL` (wait;
    the dispatcher writes an approval request) or
    :attr:`~meho_backplane.db.models.PermissionVerdict.DENY` (refuse, with
    the reason). The answer is the one of :func:`gate_decision`.

    ``decide_only`` returns the answer and writes nothing: a grant that
    would cover the call is reported but not used. ``preview_hash`` and
    ``params`` go to the decision; *params* also go to the requester check.
    *documents* are policy files to decide with in place of the stored ones
    (``meho policy explain --file``). *level* is the level in force of this
    same call when the asker has worked it out already: the step gate passes
    the level of its step check. The kept rule also holds the level in
    force of the decision (:attr:`~meho_backplane.policy.stamp.RuleStamp.level`).
    """
    from meho_backplane.operations.decide_call import CallFacts

    decision = await gate_decision(
        CallFacts(
            operator=operator,
            descriptor=descriptor,
            target=target,
            connector_id=connector_id,
            preview_hash=preview_hash,
            params=params,
            decide_only=decide_only,
            documents=documents,
            level=level,
        )
    )
    return decision.verdict, decision.reason


async def gate_decision(facts: CallFacts) -> CallDecision:
    """The answer of the policy gate for *facts*, with the rule and the level in force.

    Four refusals run first: an agent login that MEHO revoked, a step whose
    operation the tenant may not use (:func:`unavailable_step`), a caller
    who may not ask for this call at all (a Reader who asks for a change, the
    operation's own requester check), and an MCP profile with a connector
    list (#6099). Each keeps its own rule for the audit row
    (:data:`REFUSALS_BEFORE_MODEL`, ``gate:<rule>``). Then
    :func:`~meho_backplane.operations.decide_call.decide_call`
    decides by the level in force of the policy model, and keeps the rule
    that decided for the audit row
    (:func:`~meho_backplane.policy.stamp.take_rule`).

    Every place that needs the answer of a call asks here: a call, a
    preview, ``meho policy explain``, the import card of a policy file and
    the approval table.
    """
    from meho_backplane.operations.call_level import step_as_stored
    from meho_backplane.operations.decide_call import decide_call
    from meho_backplane.operations.write_steps import is_step_row

    operator, descriptor, params = facts.operator, facts.descriptor, facts.params
    forget_rule()
    revoked = await _revoked_agent_denial(operator)
    if revoked is not None:
        return _refused_before_model("agent_revoked", revoked)
    unavailable = await unavailable_step(operator.tenant_id, descriptor)
    if unavailable is not None:
        return _refused_before_model("step_not_available", unavailable)
    # The row the checks below read to tell whether the call is a change. For
    # a step of a multi-step operation it is the stored row of the step's
    # operation, and the handler's label never makes the step lighter.
    asked = (
        await step_as_stored(operator.tenant_id, descriptor)
        if is_step_row(descriptor)
        else descriptor
    )
    reader_denial = await _reader_change_denial(operator, asked, params)
    if reader_denial is not None:
        return _refused_before_model("reader_change", reader_denial)
    requester_denial = _requester_denial(operator, descriptor, params)
    if requester_denial is not None:
        return _refused_before_model("requester_check", requester_denial)
    profile_denial = await _profile_denial(
        operator, asked, facts.connector_id, facts.target, params
    )
    if profile_denial is not None:
        return _refused_before_model("mcp_profile", profile_denial)
    return await decide_call(facts)


async def unavailable_step(tenant_id: Any, descriptor: EndpointDescriptor) -> str | None:
    """Why a step of this call may not be sent, or ``None``.

    A step's operation is found the way a direct call finds it
    (:func:`~meho_backplane.operations.call_level.step_not_available`).

    * The hard rule: a step row whose operation the tenant may not use is
      refused at the step, on every path that reaches the gate.
    * The early refusal: for a multi-step operation, every step on its
      registered step lists counts, also the steps of a multi-step operation
      on such a list (:func:`_first_unavailable_step`). The call is refused
      before anything runs and before any approval request is made. The
      approved run of a multi-step operation asks the same before it starts
      (:func:`~meho_backplane.operations.approved_run_rights.approved_run_refusal`).

    A step whose operation has no stored row at all keeps the rule of a step
    with no stored row.
    """
    from meho_backplane.operations._lookup import connector_key
    from meho_backplane.operations.call_level import step_not_available
    from meho_backplane.operations.write_steps import is_step_row

    if is_step_row(descriptor):
        why = await step_not_available(tenant_id, descriptor)
        if why is None:
            return None
        return f"policy_denied: the step {descriptor.op_id!r} is not sent: {why}."
    if descriptor.source_kind != "composite":
        return None
    called = connector_key(descriptor.product, descriptor.version, descriptor.impl_id)
    found = await _first_unavailable_step(
        tenant_id, descriptor.op_id, (called,), (descriptor.op_id,), set()
    )
    if found is None:
        return None
    step, why = found
    return (
        f"policy_denied: {descriptor.op_id!r} runs nothing, because its step "
        f"{step!r} is not available: {why}."
    )


async def _first_unavailable_step(
    tenant_id: Any,
    op_id: str,
    connectors: tuple[str, ...],
    path: tuple[str, ...],
    checked: set[tuple[str, tuple[str, ...]]],
) -> tuple[str, str] | None:
    """The first step on the step lists of *op_id* that the tenant may not use, with why.

    Each step is checked on the connector that declared its list and on each
    connector in *connectors* (the connector of the call, and of the lists
    above), because a list declared under one version of a product also
    counts for a call on another version. A step that is itself a
    multi-step operation with step lists is walked the same way. *path*
    holds the operations on the way to this one, so a list that leads back
    ends. *checked* holds each nested operation with the connectors it was
    walked on, so an operation that several lists share is walked once for
    each set of connectors, and again for another set.
    """
    from meho_backplane.operations.call_level import step_not_available
    from meho_backplane.operations.governed_subops import governed_subops_for
    from meho_backplane.operations.write_steps import step_gate_row

    for surface in governed_subops_for(op_id):
        on = tuple(dict.fromkeys((surface.connector_id, *connectors)))
        for step in surface.sub_op_ids:
            for connector_id in on:
                why = await step_not_available(tenant_id, step_gate_row(connector_id, step))
                if why is not None:
                    return step, why
            if step in path or (step, on) in checked or not governed_subops_for(step):
                continue
            checked.add((step, on))
            found = await _first_unavailable_step(tenant_id, step, on, (*path, step), checked)
            if found is not None:
                return found
    return None


async def _revoked_agent_denial(operator: Operator) -> str | None:
    """Why an agent login that MEHO revoked may not call, or ``None``.

    Read from the agent's row (``DELETE /api/v1/agent-principals/{name}/revoke``),
    so a token that has not ended yet is refused too. Both logins are
    checked: the caller, when it is a machine login (an agent or a service
    account token), and the acting agent of a hosted agent run
    (:func:`resolve_actor_sub`). A login with no row is left to the other
    checks.
    """
    from meho_backplane.db.models import AgentPrincipal

    client_ids = []
    if not is_human_principal(operator) and operator.client_id:
        client_ids.append(operator.client_id)
    actor_sub = resolve_actor_sub()
    if actor_sub is not None:
        client_ids.append(actor_sub)
    if not client_ids:
        return None
    async with get_sessionmaker()() as session:
        revoked = (
            (
                await session.execute(
                    select(AgentPrincipal.keycloak_client_id).where(
                        AgentPrincipal.tenant_id == operator.tenant_id,
                        AgentPrincipal.keycloak_client_id.in_(client_ids),
                        AgentPrincipal.revoked.is_(True),
                    )
                )
            )
            .scalars()
            .first()
        )
    if revoked is None:
        return None
    return f"policy_denied: the agent login {revoked!r} is revoked in MEHO"


async def _profile_denial(
    operator: Operator,
    descriptor: EndpointDescriptor,
    connector_id: str | None,
    target: Any,
    params: dict[str, Any] | None,
) -> str | None:
    """Why the session's MCP profile refuses this call, or ``None`` (#6099).

    A read-only profile refuses a call that a Reader may not ask for
    (:func:`~meho_backplane.operations.role_floors.asks_for_change`) and a
    call :func:`_is_mutating` names a change. For a step of a multi-step
    operation, *descriptor* is the stored row of the step's operation
    (:func:`gate_decision`). The connector that runs comes from the target,
    so the target's connector is checked too, not only the ``connector_id``
    argument.
    """
    if operator.mcp_tool_profile is None:
        return None
    # Imported here: the ``mcp`` package imports this module.
    from meho_backplane.mcp.profiles import profile_denial, profile_target_denial

    mutating = await asks_for_change(operator.tenant_id, descriptor, params) or _is_mutating(
        descriptor
    )
    denial = profile_denial(operator.mcp_tool_profile, connector_id, mutating=mutating)
    if denial is not None:
        return denial
    return await profile_target_denial(operator.mcp_tool_profile, target)
