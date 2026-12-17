# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Deterministic, no-LLM sensor check-runner (#2505).

The lifespan-owned background loop at the heart of Initiative #2416's check
layer. On each cadence (default 10 s, ``SENSOR_RUNNER_TICK_INTERVAL_SECONDS``)
it claims every due :class:`~meho_backplane.db.models.Sensor` row (#2503),
resolves each sensor's stored ``target`` through the shared ``call_operation``
seam and dispatches its ``safe`` read-only op through the operations
:func:`~meho_backplane.operations.dispatcher.dispatch` seam under a synthetic
per-tenant identity, feeds the payload to #2504's pure
:func:`~meho_backplane.checks.evaluate.evaluate_assertion`, and persists the
outcome via #2503's :func:`~meho_backplane.checks.repository.record_sensor_result`.
No agent, no model call, no LLM anywhere on this path.

One loop, two cadences
======================

A single interval-tick loop drives both cadence kinds. Sub-minute *interval*
sensors ride the tick grid directly; ``>=1``-minute *cron* sensors advance via
:func:`~meho_backplane.scheduler.cron.next_fire_after`. Both share the durable
claim/advance discipline the #804 scheduler proved out. **Sub-tick cadences
quantize to the tick grid**: a sensor whose ``interval_seconds`` is below
``SENSOR_RUNNER_TICK_INTERVAL_SECONDS`` fires at most once per tick, not once
per its nominal interval (the precedent #2245 documented for the scheduler's
30 s grid). Operators wanting finer granularity lower the tick interval.

Replica-safety (copied from ``scheduler/loop.py``'s belt-and-braces)
===================================================================

Each tick acquires a process-wide ``pg_try_advisory_lock`` under
:data:`_SENSOR_RUNNER_ADVISORY_LOCK_KEY` (a fixed 63-bit key distinct from the
scheduler's ``_SCHEDULER_ADVISORY_LOCK_KEY`` and the topology per-target
keyspace) so only one replica runs the tick body at a time. The lock is
hosted on a dedicated pinned connection via
:func:`meho_backplane.db.advisory.advisory_lock` — **advisory lock and
unlock must run on the same connection** (#3010): the tick body commits
per claimed row, and a lock taken on the work session would strand on
the pooled connection the first commit releases, silently starving every
later tick that draws a different connection. A lock-miss tick logs
``sensor_tick_lock_busy`` and counts on ``advisory_lock_busy_total``;
it stamps the watchdog's tick facet but not its claim facet. Due rows are
claimed with ``FOR UPDATE SKIP LOCKED`` and each claimed row's ``next_fire_at``
is advanced by a conditional ``UPDATE ... WHERE next_fire_at=:previous`` that
commits *before* dispatch. The advisory lock alone leaves the SQLite test path
uncovered; the conditional advance is what enforces single-fire there, and the
combination is the at-most-once-per-scheduled-instant property #804 already
proved. A crashed or overlapping evaluation surfaces as staleness
(-> #2506's stale-``unknown`` derivation), never a double-fire.

No lock-wedge (#1502 regression class)
======================================

Evaluations run as tracked background :class:`asyncio.Task`s, never awaited
under the advisory lock. The tick advances the claimed rows, releases the lock,
then spawns the evaluations and returns. A hung op dispatch (or a
``requires_approval`` wait, which cannot happen here -- sensors reference only
``safe`` ops) never strands the lock for the rest of the connection's life.

Overlap + concurrency bounds
============================

Evaluations are tracked in a per-process ``dict[sensor_id, Task]``. If a
sensor's previous evaluation is still running when it comes due again, the tick
leaves the row due (it does not advance ``next_fire_at``) and logs
``sensor_evaluation_overlap_skipped``. A later tick claims the row again once
the running evaluation is done, so a due instant is deferred, never lost and
never fired twice. This matters for an edit (:mod:`.sensor_edit`): it makes
the sensor due at once so the new settings run promptly, also when the old
settings are still being checked.
Concurrent evaluations are bounded by a fixed-constant
:class:`asyncio.Semaphore` and each evaluation by an :func:`asyncio.timeout`
that maps to ``unknown``. Residual cross-replica overlap (an evaluation
outliving its cadence while the tick lock migrates replicas) is accepted, not
guarded by a DB in-flight marker: the op is ``safe``/read-only and idempotent,
the result write is last-writer-wins stamped with ``evaluated_at``, and a
marker column would strand on crash and demand a reaper -- the same
stampede-cost-below-noise-floor reasoning
:mod:`meho_backplane.memory.expiry` documents.

Dispatch identity
=================

Each dispatch runs as a synthetic per-tenant :class:`~meho_backplane.auth.operator.Operator`
with ``sub=sensor.identity_sub`` (#2503's per-row column, default
``"__sensor__"``), ``tenant_id=sensor.tenant_id``,
``TenantRole.OPERATOR`` -- the topology-refresh ``_system_operator`` mould with
the sub sourced from the row. ``principal_kind`` defaults to ``USER`` and
the operator has no web session, so
:func:`~meho_backplane.operations._validate.policy_gate` follows the token
rule (#3980): only a ``safe`` op runs at once, and anything else would wait
for approval instead of running. #2503's registration
guard enforces ``safe`` **at Sensor create time**, but a versioned re-ingest
could later re-classify a sensored op to ``caution`` / ``dangerous`` while
keeping ``requires_approval=False``. So :func:`_run_evaluation` **re-asserts the
safe-tier floor at dispatch** (#303): it re-resolves the current descriptor and
fails closed to ``unknown`` unless it is still ``safe`` -- no non-safe mutation
runs here unattended. The agent-credential path is never touched here and no
agent run may exist on this path.

``raw_jwt`` is the runner's own **service-principal** token (#2642) when
``CHECK_RUNNER_CLIENT_ID`` / ``CHECK_RUNNER_CLIENT_SECRET`` are configured, and
``""`` otherwise. This is the identity a *downstream* credential store
authenticates -- the GSM backend's WIF exchange needs a subject token, and
without one no credentialed Sensor on a per-operator-WIF deploy could evaluate
at all. It never changes MEHO's own attribution: the audit row still carries
``sensor.identity_sub``. With no principal configured, a connector requiring an
operator-context credential read still fails closed for the synthetic operator
-- such a dispatch returns a structured error and the sensor reads ``unknown``;
targets with stored credentials (the topology-refresh model) evaluate normally
either way. See :mod:`meho_backplane.auth.runner_identity`.

Result vocabulary
================

The runner never synthesizes any state other than ``unknown``: a ``status ==
"ok"`` dispatch routes its payload into #2504's evaluator and persists its
emitted ``{state, value, evidence}``; any non-``ok`` dispatch status or an
evaluation timeout persists ``unknown`` with evidence carrying the failure. A
target-resolution failure (#2595) persists ``unknown`` too, with the evidence
``reason`` in the #136/#2110 target vocabulary (``no_target`` /
``ambiguous_target`` / ``target_required`` / ``target_invalid_type``) rather
than the misleading ``no_connector`` a raw-dict dispatch used to yield.
A result the dispatcher shortened (over 50 rows / 4 KB) is checked against
the full redacted payload, not the summary (#4117, :func:`_evaluate_result`).
Rollup, hysteresis, and ``skip`` derivation belong to #2506.
"""

from __future__ import annotations

import asyncio
import contextlib
import re
import uuid
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Final, cast

import structlog
from pydantic import ValidationError
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from meho_backplane.auth.operator import Operator, TenantRole
from meho_backplane.auth.runner_identity import (
    check_runner_jwt,
    reset_check_runner_token_cache,
)
from meho_backplane.checks.assertions import AssertionOutcome, AssertionSpec
from meho_backplane.checks.auth_park import (
    AUTH_FAILED_ERROR_CODE,
    AUTH_PARK_REASON,
    count_auth_outcome,
)
from meho_backplane.checks.evaluate import evaluate_assertion
from meho_backplane.checks.events import publish_sensor_changed, publish_sensor_parked
from meho_backplane.checks.investigate import investigate_on_transition, is_worsening
from meho_backplane.checks.park_notify import ParkNotice, schedule_sensor_parked_notification
from meho_backplane.checks.repository import (
    accelerate_sensor_next_fire,
    advance_sensor_next_fire,
    claim_due_sensors,
    park_sensor,
    record_sensor_result,
)
from meho_backplane.checks.watchdog import note_tick_completed, reset_watchdog_state
from meho_backplane.connectors.schemas import OperationResult
from meho_backplane.db.advisory import advisory_lock
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import Sensor, SensorStatus
from meho_backplane.metrics import note_loop_tick
from meho_backplane.op_classes import call_always_waits, is_safe_write
from meho_backplane.operations._lookup import lookup_descriptor, parse_connector_id
from meho_backplane.operations._secret_values import split_reveal_secret
from meho_backplane.operations.approval_queue import load_approve_policy
from meho_backplane.operations.dispatcher import dispatch
from meho_backplane.operations.failed_call import (
    FailedCall,
    FailedCallCapture,
    failed_call_capture_var,
)
from meho_backplane.operations.meta_tools import _resolve_target_or_error
from meho_backplane.operations.reducer import FullResultCapture, full_result_capture_var
from meho_backplane.operations.secret_ref import call_sets_secret_ref
from meho_backplane.operations.shutdown_drain import is_draining
from meho_backplane.scheduler.cron import (
    InvalidCronExpressionError,
    InvalidTimezoneError,
)
from meho_backplane.settings import get_settings
from meho_backplane.targets.caller_view import SYSTEM, NoTargetViewError, bound_target_view

__all__ = [
    "run_one_sensor_tick",
    "sensor_runner_refusal",
    "start_sensor_runner",
    "stop_sensor_runner",
]

#: 63-bit signed-int key for ``pg_try_advisory_lock``. A fixed literal so every
#: replica computes the same key and exactly one holds the lock at a time.
#: Deliberately distinct from the scheduler's ``_SCHEDULER_ADVISORY_LOCK_KEY``
#: (``0x4D45_484F_5343_4844`` -- "MEHOSCHD") and from the topology scheduler's
#: per-target blake2b keyspace, so the sensor runner and the agent scheduler
#: never contend on one lock. "MEHOSENS".
_SENSOR_RUNNER_ADVISORY_LOCK_KEY: int = 0x4D45_484F_5345_4E53

#: Maximum sensor rows claimed per tick. Bounds per-tick work even under a
#: catch-up burst after an outage; the next tick picks up the rest. Matches the
#: scheduler's ``_CLAIM_BATCH_LIMIT`` posture -- a dumb, fixed loop bound.
_CLAIM_BATCH_LIMIT: int = 50

#: Ceiling on concurrent in-flight evaluations. A fixed constant (not a
#: per-deployment tunable), same posture as :data:`_CLAIM_BATCH_LIMIT`: a tick
#: may claim up to the batch limit, and this bounds how many op dispatches hit
#: their targets at once so a wide sensor fleet cannot open 50 simultaneous
#: connector calls.
_MAX_CONCURRENT_EVALUATIONS: int = 16

#: Per-evaluation wall-clock ceiling (seconds). A backstop above the
#: connector's own timeouts: a dispatch that hangs past this maps the sensor to
#: ``unknown`` rather than pinning an evaluation slot forever. A fixed constant
#: for the same substrate-minimalism reason as the bounds above.
_EVAL_TIMEOUT_SECONDS: float = 30.0

#: Per-process registry of in-flight evaluation tasks, keyed by sensor id. The
#: overlap guard reads it (skip a sensor whose previous evaluation is not
#: ``done()``); :func:`stop_sensor_runner` cancels every outstanding task.
_IN_FLIGHT: dict[uuid.UUID, asyncio.Task[None]] = {}

#: Lazily-created concurrency semaphore. Built on first use in the running loop
#: rather than at import so it binds to the app's event loop (an
#: import-time-constructed ``asyncio`` primitive strands across the per-test
#: event loops pytest-asyncio creates). Reset via
#: :func:`reset_sensor_runner_state`.
_EVAL_SEMAPHORE: asyncio.Semaphore | None = None


def _log() -> structlog.typing.FilteringBoundLogger:
    """Resolve the structlog logger per call (not a module-level proxy).

    A module-level ``_log = structlog.get_logger(__name__)`` proxy caches its
    bound methods on first use under the production
    ``cache_logger_on_first_use=True`` config; a later
    :func:`structlog.testing.capture_logs` in the same worker then cannot reach
    the orphaned closure, so the overlap-skip test's log assertion flakes under
    pytest-xdist ``loadscope``. Resolving the logger on every call reads the
    live config each time.

    The :func:`~typing.cast` documents the runtime type the production
    ``make_filtering_bound_logger`` config yields; ``structlog.get_logger`` is
    typed ``Any`` in the stubs, so an un-cast return trips ``no-any-return``.
    """
    return cast("structlog.typing.FilteringBoundLogger", structlog.get_logger(__name__))


def _eval_semaphore() -> asyncio.Semaphore:
    """Get (or lazily build) the concurrency semaphore for the current loop."""
    global _EVAL_SEMAPHORE
    if _EVAL_SEMAPHORE is None:
        _EVAL_SEMAPHORE = asyncio.Semaphore(_MAX_CONCURRENT_EVALUATIONS)
    return _EVAL_SEMAPHORE


def reset_sensor_runner_state() -> None:
    """Drop all per-process runner state (test seam).

    Clears the in-flight registry, the lazily-built semaphore, the
    check-runner principal's cached token, and the #2763 watchdog's
    tick-stamp/stall state, so a fresh test starts with no leftover
    tasks, a semaphore bound to its own event loop, no token minted
    against another test's settings, and no stall latched from a prior
    test's clock. Mirrors
    :func:`meho_backplane.db.engine.reset_engine_for_testing`'s role as an
    explicit reset for module-level state.
    """
    _IN_FLIGHT.clear()
    global _EVAL_SEMAPHORE
    _EVAL_SEMAPHORE = None
    reset_check_runner_token_cache()
    reset_watchdog_state()


@dataclass(frozen=True, slots=True)
class _SensorSnapshot:
    """The immutable view an evaluation needs, detached from the tick session.

    Captured while the claimed row is still fresh in the tick's session, so the
    backgrounded evaluation (which opens its own short session) never touches an
    expired ORM object bound to a closed session.
    """

    id: uuid.UUID
    tenant_id: uuid.UUID
    name: str
    connector_id: str
    op_id: str
    target: dict[str, object] | None
    params: dict[str, object]
    assertion: dict[str, object]
    identity_sub: str

    @classmethod
    def from_row(cls, row: Sensor) -> _SensorSnapshot:
        return cls(
            id=row.id,
            tenant_id=row.tenant_id,
            name=row.name,
            connector_id=row.connector_id,
            op_id=row.op_id,
            target=row.target,
            params=row.params,
            assertion=row.assertion,
            identity_sub=row.identity_sub,
        )


async def _sensor_operator(snap: _SensorSnapshot) -> Operator:
    """Build the synthetic per-tenant operator a sensor dispatch runs as.

    ``raw_jwt`` carries the check-runner service principal's token when one is
    configured (#2642, :func:`~meho_backplane.auth.runner_identity.check_runner_jwt`)
    and is empty otherwise. With a principal, a target whose credentials need
    an operator-context read resolves under that principal -- which is what
    makes a Sensor on a per-operator-WIF GSM deploy evaluate at all, since the
    WIF exchange needs a subject token. Without one the behaviour is unchanged:
    targets with stored credentials evaluate normally, a target needing an
    operator-context read fails closed to a structured error (-> ``unknown``).

    MEHO's own audit attribution stays ``snap.identity_sub`` either way: the
    ``sub`` is the sensor's identity, the bearer token is the runner's. The two
    deliberately differ -- the sensor row is what MEHO attributes the
    evaluation to, the principal is what the *downstream* credential store
    authenticates. ``principal_kind`` defaults to ``USER``, so the policy gate
    auto-executes the ``safe`` op #2503's registration guard restricts sensors
    to (minting a token does not change the policy path).

    The operator additionally carries ``check_runner_dispatch=True`` -- the
    internal-only marker (#2757) that routes its Vault JWT logins to
    ``vault_check_runner_role`` when an operator has provisioned a dedicated
    bounded role; unset, that marker is a no-op and the login keeps
    ``vault_oidc_role``. The inbound event intake
    (:func:`~meho_backplane.events.ingest.service._build_ingest_operator`)
    is the only other site that sets the marker: it presents the same
    runner token, so it must log in under the same role.
    """
    return Operator(
        sub=snap.identity_sub,
        name=None,
        email=None,
        raw_jwt=await check_runner_jwt(),
        tenant_id=snap.tenant_id,
        tenant_role=TenantRole.OPERATOR,
        # #2757 -- internal-only marker: routes this synthetic dispatch
        # operator's Vault JWT logins to ``vault_check_runner_role`` when one
        # is configured, so a bounded role can scope background dispatch.
        # principal_kind stays USER (see above) so the policy gate is unchanged.
        check_runner_dispatch=True,
        in_code_kind="system",
    )


#: ``reason`` of an ``unknown`` outcome where the call to the target did not
#: succeed (or did not run, for example because it waits for a person). A
#: target that does not resolve also has no successful call; its outcome
#: carries ``dispatch_error`` in the evidence.
#: The reason of a tick that MEHO does not start: a stored policy part cannot be read.
STORED_POLICY_NOT_READABLE: Final = "stored_policy_not_readable"

_NO_DISPATCH_OK_REASONS = frozenset(
    {
        STORED_POLICY_NOT_READABLE,
        "op_descriptor_missing",
        "op_not_safe_at_dispatch",
        "op_is_write_at_dispatch",
        "op_waits_for_person",
        "evaluation_timeout",
        "dispatch_error",
        "dispatch_not_ok",
    }
)


def _dispatch_was_ok(outcome: AssertionOutcome) -> bool:
    """Whether *outcome* comes from a call to the target that succeeded."""
    if outcome.state != "unknown":
        return True
    evidence = outcome.evidence
    return (
        evidence.get("reason") not in _NO_DISPATCH_OK_REASONS and "dispatch_error" not in evidence
    )


def _unknown_outcome(reason: str, **extra: object) -> AssertionOutcome:
    """An ``unknown`` outcome carrying *reason* (+ any extra evidence)."""
    evidence: dict[str, object] = {"reason": reason}
    evidence.update(extra)
    return AssertionOutcome(state="unknown", value=None, evidence=evidence)


#: The ``dispatch_error`` of a failed call whose result names no usable error code.
UNNAMED_ERROR: Final = "error"

#: An error code or an error class name a check result keeps: one word of
#: ASCII letters, digits and ``_``, at most 64 characters, not starting with a digit.
_ERROR_NAME: Final = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,63}")


def is_error_name(value: object) -> bool:
    """Whether *value* is an error code or an error class name a check result keeps."""
    return isinstance(value, str) and _ERROR_NAME.fullmatch(value) is not None


def error_name(value: str) -> str:
    """*value* when it is an error name (:func:`is_error_name`), else :data:`UNNAMED_ERROR`."""
    return value if is_error_name(value) else UNNAMED_ERROR


def rule_error_text(exc: Exception) -> str:
    """The ``error`` of a rule step that raised: an error code and the error class.

    A stored rule that does not fit the rule format gives
    ``<kind>: ValidationError``, where ``<kind>`` is the kind of its first
    error (for example ``extra_forbidden``). It holds no path, no key and no
    message. Any other error gives its class name (:func:`error_name`).
    """
    name = error_name(type(exc).__name__)
    if isinstance(exc, ValidationError):
        kind = exc.errors(include_input=False, include_url=False)[0]["type"]
        return f"{kind}: {name}" if is_error_name(kind) else name
    return name


def _raised_outcome(snap: _SensorSnapshot, exc: Exception) -> AssertionOutcome:
    """The ``unknown`` outcome of a run step that raised: the error class, no text."""
    error_class = error_name(type(exc).__name__)
    _log().warning("sensor_evaluation_raised", sensor_id=str(snap.id), error_class=error_class)
    return _unknown_outcome("dispatch_error", error=error_class)


def _check_error_text(error: str | None, extras: Mapping[str, object]) -> str | None:
    """The ``dispatch_error`` of a check result: the error code and the error class.

    It is ``<error_code>: <error class>`` when both are error names
    (:func:`is_error_name`), else the error code alone. A result with no
    usable code gives :data:`UNNAMED_ERROR`. The check result keeps no error text.
    """
    if error is None:
        return None
    code, name = extras.get("error_code"), extras.get("exception_class")
    if not is_error_name(code):
        return UNNAMED_ERROR
    if is_error_name(name):
        return f"{code}: {name}"
    return cast(str, code)


def _failed_call_evidence(call: FailedCall | None) -> dict[str, object]:
    """The HTTP status, or the phase, of the call that failed.

    Only the facts the call had: a call with an HTTP answer has no phase,
    and a call with no answer has no status.
    """
    if call is None:
        return {}
    facts = {"http_status": call.http_status, "phase": call.phase}
    return {key: value for key, value in facts.items() if value is not None}


def _target_resolution_outcome(envelope: dict[str, object]) -> AssertionOutcome:
    """Map a #136/#2110 target-resolution error envelope to an ``unknown`` outcome.

    The runner resolves the sensor's stored ``target`` through the same
    :func:`~meho_backplane.operations.meta_tools._resolve_target_or_error` seam
    every other dispatch caller (``call_operation`` / ``preview_operation``)
    runs before dispatch. A resolution failure rides the dispatcher envelope
    (``status="error"`` + ``extras.error_code`` -- ``no_target`` /
    ``ambiguous_target`` / ``target_required`` / ``target_invalid_type``), so
    surface that ``error_code`` verbatim as the evidence ``reason``. Before
    #2595 the raw stored dict went straight to ``dispatch``, which read no
    ``product`` / ``version`` off it and mislabelled every target-bound sensor
    ``no_connector``; the resolved row makes the connector resolve and a
    genuinely broken target reads in the target-failure vocabulary instead.
    """
    extras = envelope.get("extras")
    error_code = extras.get("error_code") if isinstance(extras, dict) else None
    return _unknown_outcome(
        str(error_code) if error_code else "target_error",
        dispatch_error=envelope.get("error"),
    )


async def _safe_tier_floor(snap: _SensorSnapshot) -> AssertionOutcome | None:
    """Re-assert the safe-tier floor at dispatch (#303). ``None`` means proceed.

    The create guard
    (:class:`~meho_backplane.checks.service.SensorRequiresSafeOperationError`)
    proves ``safety_level == "safe"`` only at registration. The non-agent policy
    verdict never re-consults ``safety_level`` for the runner's synthetic
    ``USER`` operator (it parks only the ``destructive`` / ``requires_approval``
    tiers), so an op re-ingested to ``caution`` / ``dangerous`` after the Sensor
    was created -- while keeping ``requires_approval=False`` -- would otherwise
    auto-execute its mutation on every unattended tick. Re-resolve the current
    descriptor with the same helper the create guard uses
    (:func:`~meho_backplane.operations._lookup.lookup_descriptor`) and fail
    closed to ``unknown`` when it is missing or no longer ``safe``. A ``safe`` op
    that its connector marks as a safe write
    (:func:`~meho_backplane.op_classes.is_safe_write`) is also ``unknown``:
    it needs no approval, but it is a write. A call that waits for a person
    on every call (:func:`~meho_backplane.op_classes.call_always_waits`) is
    ``unknown`` too. A still-safe read returns ``None``
    and dispatches unchanged. ``parse_connector_id`` is
    forgiving (never raises); a descriptor read that errors rides
    :func:`_run_evaluation`'s never-raises contract to ``unknown`` as well.
    """
    # While a stored policy part of the tenant cannot be read, MEHO starts no
    # tick: every call would wait for a person.
    if (await load_approve_policy(snap.tenant_id)).not_readable_in():
        return _unknown_outcome(STORED_POLICY_NOT_READABLE)
    product, version, impl_id = parse_connector_id(snap.connector_id)
    descriptor = await lookup_descriptor(
        tenant_id=snap.tenant_id,
        product=product,
        version=version,
        impl_id=impl_id,
        op_id=snap.op_id,
    )
    if descriptor is None:
        return _unknown_outcome("op_descriptor_missing")
    if descriptor.safety_level != "safe":
        return _unknown_outcome(
            "op_not_safe_at_dispatch",
            safety_level=descriptor.safety_level,
        )
    if is_safe_write(snap.op_id):
        # A ``safe`` write (for example a GitHub ticket write) needs no
        # approval, but it is not a read: never run it on a tick.
        return _unknown_outcome("op_is_write_at_dispatch", safety_level=descriptor.safety_level)
    if call_always_waits(snap.op_id, snap.params) or call_sets_secret_ref(descriptor, snap.params):
        # A call that waits for a person on every call (a read inside a
        # guest, for example) never runs on a tick, and never fills the
        # approval queue with a request per tick.
        return _unknown_outcome("op_waits_for_person", safety_level=descriptor.safety_level)
    return None


async def _run_evaluation(snap: _SensorSnapshot) -> AssertionOutcome:
    """Re-gate on safety, resolve the target, dispatch the op, and evaluate. Never raises.

    A **dispatch-time safe-tier floor** guards the dispatch (:func:`_safe_tier_floor`,
    #303): a sensored op re-classified above ``safe`` after create records
    ``unknown`` here instead of auto-executing unattended.

    The stored ``target`` is then resolved through the shared ``call_operation``
    seam (:func:`~meho_backplane.operations.meta_tools._resolve_target_or_error`)
    before dispatch -- the dispatcher's connector resolver reads ``product`` /
    ``version`` off a resolved :class:`~meho_backplane.db.models.Target` row, not
    off the raw stored dict, so skipping this step mislabelled every
    target-bound sensor ``no_connector`` (#2595). A resolution failure maps to
    ``unknown`` in the #136/#2110 target vocabulary; ``status == "ok"`` routes
    the payload into #2504's evaluator; any non-``ok`` dispatch status, an
    evaluation timeout, or a spec/evaluator failure maps to ``unknown`` with the
    cause in the evidence.
    """
    now = datetime.now(UTC)
    try:
        async with asyncio.timeout(_EVAL_TIMEOUT_SECONDS):
            # Dispatch-time safe-tier floor (#303): refuse to dispatch a
            # sensored op that is no longer ``safe``. Runs before the operator
            # is built or the target is resolved, so a re-classified op does
            # neither -- it just records ``unknown``.
            floor_outcome = await _safe_tier_floor(snap)
            if floor_outcome is not None:
                return floor_outcome
            # Inside the timeout: building the operator may mint a
            # check-runner principal token (#2642), i.e. reach Keycloak. That
            # call carries its own HTTP timeout, but a slow IdP must burn the
            # evaluation budget like any other step rather than stall the
            # evaluation task outside every deadline.
            operator = await _sensor_operator(snap)
            # Resolve name/alias -> Target row the same way call_operation does;
            # ``bind_audit_target=False`` -- the runner is off the HTTP
            # AuditMiddleware path (the dispatcher stamps ``target_id`` off the
            # resolved row directly), so there is no contextvar consumer here.
            resolved_target, target_error = await _resolve_target_or_error(
                operator, snap.op_id, snap.target, bind_audit_target=False
            )
            if target_error is not None:
                return _target_resolution_outcome(target_error)
            # #4117: ask the dispatcher for the full redacted payload beside
            # the shortened result, so the rule runs over every row.
            capture = FullResultCapture()
            capture_reset = full_result_capture_var.set(capture)
            failed = FailedCallCapture()
            failed_token = failed_call_capture_var.set(failed)
            # A Sensor always reads the default view, with secret values
            # hidden. The create, edit and import checks refuse
            # ``reveal_secret``; a stored row that has it runs without it.
            params, _ = split_reveal_secret(dict(snap.params))
            try:
                result = await dispatch(
                    operator=operator,
                    connector_id=snap.connector_id,
                    op_id=snap.op_id,
                    target=resolved_target,
                    params=params,
                )
            finally:
                failed_call_capture_var.reset(failed_token)
                full_result_capture_var.reset(capture_reset)
    except TimeoutError:
        return _unknown_outcome(
            "evaluation_timeout",
            timeout_seconds=_EVAL_TIMEOUT_SECONDS,
        )
    except NoTargetViewError:
        # A path that binds no view of the targets is a fault of MEHO: loud,
        # not an ``unknown`` check result.
        raise
    except Exception as exc:
        # Never-raises contract: dispatch() is contracted not to raise, but a
        # connector/transport bug must not strand the sensor's projection --
        # map it to ``unknown``, not a crashed task. (asyncio.CancelledError is
        # a BaseException, so cooperative cancellation still propagates.)
        return _raised_outcome(snap, exc)

    if (result.extras or {}).get("reason_code") == "policy_not_readable":
        # The stored policy cannot be read: the call stored no approval request.
        return _unknown_outcome(STORED_POLICY_NOT_READABLE, dispatch_status=result.status)
    if result.status != "ok":
        extra: dict[str, object] = {}
        if (result.extras or {}).get("error_code") == AUTH_FAILED_ERROR_CODE:
            extra["error_code"] = AUTH_FAILED_ERROR_CODE
        return _unknown_outcome(
            "dispatch_not_ok",
            dispatch_status=result.status,
            dispatch_error=_check_error_text(result.error, result.extras or {}),
            **(
                _failed_call_evidence(failed.call)
                if get_settings().checks_failed_call_details
                else {}
            ),
            **extra,
        )

    try:
        spec = AssertionSpec.model_validate(snap.assertion)
        return _evaluate_result(spec, result, capture, now=now)
    except Exception as exc:
        # Never-raises contract: a corrupt persisted spec or an unexpected
        # evaluator failure is an ``unknown`` outcome, not a crashed task.
        return _unknown_outcome("assertion_evaluation_error", error=rule_error_text(exc))


def _evaluate_result(
    spec: AssertionSpec,
    result: OperationResult,
    capture: FullResultCapture,
    *,
    now: datetime,
) -> AssertionOutcome:
    """Check *spec* against the full result when the dispatch shortened it (#4117).

    A result over the reduction threshold (50 rows / 4 KB) reaches the caller
    as a summary plus a handle: a long list keeps only counts, a big object
    keeps only its small top-level values. A rule on the rows (``$.hosts[*]``)
    or on a nested object (``$.data.result``) then reads ``unknown`` with
    ``missing key`` -- the sensor stops working exactly when the answer grows.
    So the runner checks the full redacted payload the dispatcher captured
    before the reduce. The summary stays the fallback for a rule that reads
    it on purpose (``$.row_count``): when the full payload cannot answer the
    rule and the summary can, the summary's outcome wins and the evidence
    says so (``checked: "summary"``). A payload the reducer refused under its
    admission work limit is too big to check and reads ``result_too_large``.
    Evidence samples stay bounded by the evaluator (at most 5 rows).
    """
    if result.handle is None or not capture.captured:
        # Not shortened: ``result.result`` is already the whole payload.
        return evaluate_assertion(spec, result.result, now=now)
    fetch_more = result.handle.fetch_more
    drill_in = fetch_more.drill_in if fetch_more is not None else None
    if drill_in is not None and drill_in.reason == "admission_limit_exceeded":
        return _unknown_outcome(
            "result_too_large",
            handle_id=str(result.handle.handle_id),
            total_rows=result.handle.total_rows,
        )
    outcome = evaluate_assertion(spec, capture.payload, now=now)
    if outcome.state != "unknown":
        return outcome
    summary_outcome = evaluate_assertion(spec, result.result, now=now)
    if summary_outcome.state == "unknown":
        return outcome
    evidence = {**summary_outcome.evidence, "checked": "summary"}
    return summary_outcome.model_copy(update={"evidence": evidence})


async def _count_auth_outcome(
    session: AsyncSession,
    snap: _SensorSnapshot,
    row: Sensor | None,
    outcome: AssertionOutcome,
    evaluated_at: datetime,
) -> ParkNotice | None:
    """Count a refused login. Pause the Sensor at the limit.

    Only a result whose call to the target succeeded sets the count back
    to 0.

    Runs in the open transaction of :func:`_persist_outcome`, so the count,
    the pause and the event commit together with the result. Returns the
    warning mail to send once that transaction commits, or ``None``.
    """
    settings = get_settings()
    parked = await count_auth_outcome(
        session,
        snap.id,
        auth_failed=outcome.evidence.get("error_code") == AUTH_FAILED_ERROR_CODE,
        dispatch_ok=_dispatch_was_ok(outcome),
        threshold=settings.sensor_auth_failure_park_threshold,
    )
    if not parked or row is None:
        return None
    _log().warning("sensor_paused", sensor_id=str(snap.id), reason=AUTH_PARK_REASON)
    if settings.checks_agent_events:
        await publish_sensor_parked(
            session,
            tenant_id=snap.tenant_id,
            sensor_id=row.id,
            sensor_name=row.name,
            target=row.target,
            connector_id=row.connector_id,
            op_id=row.op_id,
            parked_at=evaluated_at,
        )
    return ParkNotice(
        tenant_id=snap.tenant_id,
        sensor_id=row.id,
        sensor_name=row.name,
        target=row.target,
        connector_id=row.connector_id,
        op_id=row.op_id,
        parked_at=evaluated_at,
    )


async def _persist_outcome(snap: _SensorSnapshot, outcome: AssertionOutcome) -> None:
    """Write *outcome* onto the sensor's latest-state projection (own session).

    When the persist leaves a confirmation window open (#2799 --
    ``record_sensor_result`` held the reading as a pending soft state
    instead of committing it), pull the row's ``next_fire_at`` to
    ``min(next_fire_at, evaluated_at + retry_backoff_seconds)`` so the
    confirming re-evaluation runs on the accelerated schedule. The
    re-check then rides the existing claim/advance/overlap machinery
    unchanged -- no in-process sleep loop (which would die on
    :func:`stop_sensor_runner` and pin ``_IN_FLIGHT``), and effective
    spacing quantizes up to the tick grid like any sub-tick cadence.
    This acceleration is runner-local: satellite-posted results share
    the same commit gate but re-check at their own posting cadence.

    After the projection commits, hand off to #2507's transition detector: it
    recomputes the rollup for the Dashboards holding this sensor, maintains the
    ``last_rollup_state`` memo, and fires a diagnose-only investigator on a
    green->non-green edge. The hook never raises (its contract), so the persist
    path is unaffected by any investigation-side failure -- and it runs on every
    result (not only state changes) because a ``for:`` hold expiring flips a
    Dashboard non-green with no sensor-state change. An *unconfirmed*
    reading never changes ``last_state``, so the fold the detector
    recomputes sees no edge from it. The detector is also told when this
    result ended the Sensor's acknowledgement because its time was up
    (#4128): no memo moves then, so the detector itself puts the warning
    mail back for a Sensor that still fails.
    """
    evaluated_at = datetime.now(UTC)
    # #2756: persist a per-tick evidence-history row alongside the projection
    # when retention is enabled. ``CHECKS_EVIDENCE_RETENTION_DAYS == 0``
    # disables the feature (no history rows -- the pre-#2756 latest-only
    # behaviour); the append rides ``record_sensor_result``'s own transaction
    # so it commits or rolls back atomically with the projection update.
    settings = get_settings()
    record_history = settings.checks_evidence_retention_days > 0
    sessionmaker = get_sessionmaker()
    async with sessionmaker() as session:
        previous_state: str | None = None
        if settings.checks_agent_events:
            # #6180: remember the committed state before the persist moves it.
            before = await session.get(Sensor, snap.id)
            previous_state = before.last_state if before is not None else None
        recorded = await record_sensor_result(
            session,
            sensor_id=snap.id,
            state=outcome.state,
            value=outcome.value,
            evidence=outcome.evidence,
            evaluated_at=evaluated_at,
            record_history=record_history,
        )
        # Identity-map read (record_sensor_result already loaded the row;
        # a missing row means it was deleted mid-evaluation -- nothing to
        # accelerate).
        row = await session.get(Sensor, snap.id)
        park_notice = await _count_auth_outcome(session, snap, row, outcome, evaluated_at)
        if row is not None and row.pending_state is not None:
            await accelerate_sensor_next_fire(
                session,
                snap.id,
                not_later_than=evaluated_at + timedelta(seconds=row.retry_backoff_seconds),
            )
        if settings.checks_agent_events and recorded.changed and row is not None:
            # #6180: the event shares this transaction with ``last_state``, so
            # both commit, or neither does.
            await publish_sensor_changed(
                session,
                tenant_id=snap.tenant_id,
                sensor_id=row.id,
                sensor_name=row.name,
                previous_state=previous_state or "unknown",
                state=row.last_state,
                severity=row.severity,
                worsening=is_worsening(previous_state or "unknown", row.last_state),
                target=row.target,
                connector_id=row.connector_id,
                op_id=row.op_id,
                evaluated_at=evaluated_at,
            )
        await session.commit()
    if park_notice is not None:
        schedule_sensor_parked_notification(park_notice)
    await investigate_on_transition(
        sensor_id=snap.id,
        tenant_id=snap.tenant_id,
        acknowledgement_expired=recorded.acknowledgement_ended == "expired",
    )


async def _still_active(sensor_id: uuid.UUID) -> bool:
    """True when the Sensor still exists and is ``active``.

    A claimed evaluation can wait for a free slot. In that time an operator
    may pause the Sensor (or delete it), so the check runs right before the
    call to the target.
    """
    async with get_sessionmaker()() as session:
        status = await session.scalar(select(Sensor.status).where(Sensor.id == sensor_id))
    return status == SensorStatus.ACTIVE.value


async def _evaluate_and_record(snap: _SensorSnapshot) -> None:
    """One backgrounded evaluation: dispatch -> evaluate -> persist.

    Bounded by the concurrency semaphore (around the dispatch/evaluate step)
    and the per-evaluation timeout inside :func:`_run_evaluation`. Every failure
    mode is contained so a broken evaluation never crashes the task with an
    unretrieved exception; ``CancelledError`` propagates so shutdown can cancel
    cleanly.
    """
    try:
        async with _eval_semaphore():
            if not await _still_active(snap.id):
                _log().info(
                    "sensor_evaluation_skipped_not_active",
                    sensor_id=str(snap.id),
                    sensor_name=snap.name,
                )
                return
            outcome = await _run_evaluation(snap)
        await _persist_outcome(snap, outcome)
        _log().info(
            "sensor_evaluated",
            sensor_id=str(snap.id),
            sensor_name=snap.name,
            state=outcome.state,
        )
    except asyncio.CancelledError:
        raise
    except Exception:
        _log().warning(
            "sensor_evaluation_errored",
            sensor_id=str(snap.id),
            exc_info=True,
        )


def _evaluation_in_flight(sensor_id: uuid.UUID) -> bool:
    """True while a previous evaluation of *sensor_id* is still running."""
    existing = _IN_FLIGHT.get(sensor_id)
    return existing is not None and not existing.done()


def _log_overlap_skipped(sensor_id: uuid.UUID, sensor_name: str) -> None:
    _log().info(
        "sensor_evaluation_overlap_skipped",
        sensor_id=str(sensor_id),
        sensor_name=sensor_name,
    )


def _spawn_evaluation(snap: _SensorSnapshot) -> bool:
    """Spawn a background evaluation for *snap* unless one is still in flight.

    Returns ``True`` when a task was spawned, ``False`` on an overlap skip. The
    overlap guard is the only per-sensor serialization. The claim loop in
    :func:`_claim_and_spawn_due` already checks it before it advances a row;
    this check is the last line for a task that started in between. Runs
    outside the advisory lock.
    """
    if _evaluation_in_flight(snap.id):
        _log_overlap_skipped(snap.id, snap.name)
        return False
    task = asyncio.create_task(
        _evaluate_and_record(snap),
        name=f"sensor-eval-{snap.id}",
    )
    _IN_FLIGHT[snap.id] = task
    task.add_done_callback(lambda t: _discard_task(snap.id, t))
    return True


def _discard_task(sensor_id: uuid.UUID, task: asyncio.Task[None]) -> None:
    """Drop a finished evaluation from the in-flight registry (if still current)."""
    if _IN_FLIGHT.get(sensor_id) is task:
        del _IN_FLIGHT[sensor_id]


async def run_one_sensor_tick() -> int:
    """Execute one runner tick. Returns the number of evaluations dispatched.

    Public so tests can drive a deterministic single tick without the cadence
    sleep (mould: :func:`meho_backplane.scheduler.loop.run_one_tick`). Claims
    due sensors under the advisory lock, advances each claimed row's
    ``next_fire_at`` (committing before dispatch), parks a row whose persisted
    cadence no longer parses, then -- after releasing the lock -- spawns a
    backgrounded evaluation per claimed row. A row whose previous evaluation
    is still running is neither advanced nor spawned: it stays due for a
    later tick (the overlap guard). The tick never awaits the evaluations, so
    it returns promptly and the lock is held for the DB work only.

    Every *completed* tick -- including the lock-not-acquired no-op -- stamps
    the #2763 watchdog via :func:`~meho_backplane.checks.watchdog.note_tick_completed`
    (which also emits the recovery event when a stall was flagged, and never
    raises); only a lock-acquired tick also stamps the claim facet
    (``lock_acquired``, #3010), so a runner starved by a stranded or
    contended lock stays visible on ``seconds_since_last_claim`` while its
    loop still reads alive. A tick that raises deliberately does not stamp: a
    loop that fails every tick is a stalled evaluation plane and must trip the
    watchdog.

    The tick binds the view of MEHO's own work
    (:data:`~meho_backplane.targets.caller_view.SYSTEM`) itself, so every
    evaluation it spawns reads targets with that view, also when the tick
    runs outside the runner loop.
    """
    with bound_target_view(SYSTEM):
        lock_acquired, dispatched = await _claim_and_spawn_due()
    await note_tick_completed(lock_acquired=lock_acquired)
    return dispatched


async def _claim_and_spawn_due() -> tuple[bool, int]:
    """The tick body: claim + advance under the lock, then spawn evaluations.

    Returns ``(lock_acquired, dispatched)`` so the caller can stamp the
    watchdog's claim facet only for ticks that actually held the lock.

    The advisory lock lives on its own pinned connection
    (:func:`~meho_backplane.db.advisory.advisory_lock`, #3010) while the
    claim/advance work runs on a separate session that commits per row.
    Lock and unlock must run on the same connection: taken on the work
    session, the first per-row commit would return that connection to the
    pool, the ``finally`` unlock would land on a different one, and the
    lock would strand on an idle pooled connection -- every later tick
    drawing any other connection would skip silently (#3010's observed
    ~35-50 % cadence).
    """
    if is_draining():
        # #5024: a stopping pod claims no sensor. The next pod checks it.
        return (False, 0)
    now = datetime.now(UTC)
    to_dispatch: list[_SensorSnapshot] = []
    async with advisory_lock(_SENSOR_RUNNER_ADVISORY_LOCK_KEY, subsystem="sensor_runner") as locked:
        if not locked:
            # #3010: the silent zero-claim tick made the stranded-lock class
            # invisible; the log + the helper's counter make it observable.
            _log().info("sensor_tick_lock_busy")
            return (False, 0)
        sessionmaker = get_sessionmaker()
        async with sessionmaker() as session:
            rows = await claim_due_sensors(session, now=now, limit=_CLAIM_BATCH_LIMIT)
            for row in rows:
                try:
                    if _evaluation_in_flight(row.id):
                        # Leave the row due: the advance would commit before
                        # the overlap skip and lose this instant (an edit's
                        # "run at once" would wait a whole cadence).
                        _log_overlap_skipped(row.id, row.name)
                        continue
                    try:
                        advanced = await advance_sensor_next_fire(session, row, fire_instant=now)
                    except (InvalidCronExpressionError, InvalidTimezoneError) as exc:
                        await park_sensor(
                            session,
                            row.id,
                            reason=f"invalid_cadence:{type(exc).__name__}",
                        )
                        # Commit the park so a later sibling-row rollback cannot
                        # revert it and leave the row re-tripping every tick.
                        await session.commit()
                        _log().warning(
                            "sensor_paused",
                            sensor_id=str(row.id),
                            reason=str(exc),
                        )
                        continue
                    if advanced is None:
                        # Another claimer already advanced this row -- it owns
                        # this tick.
                        continue
                    # Snapshot while the row is fresh, then commit the advance
                    # before dispatch (release the row lock).
                    snap = _SensorSnapshot.from_row(row)
                    await session.commit()
                    to_dispatch.append(snap)
                except Exception:
                    # Per-row isolation: one bad row never stalls the tick.
                    _log().exception("sensor_tick_row_failed", sensor_id=str(row.id))
                    await session.rollback()

    # Advisory lock released, advances committed. Spawn the evaluations as
    # background tasks -- never awaited here (the #1502 lock-wedge class).
    dispatched = 0
    for snap in to_dispatch:
        if _spawn_evaluation(snap):
            dispatched += 1
    return (True, dispatched)


def sensor_runner_refusal() -> str | None:
    """Return why the runner must not start, or ``None`` when it may start.

    The runner reads secrets for every tenant with one identity. With a
    service principal (``CHECK_RUNNER_CLIENT_ID`` / ``_SECRET``) on an
    install that uses Vault (``VAULT_ADDR`` set), that identity needs its own
    Vault role, bounded to the secrets Sensors read. So the runner refuses to
    start when ``VAULT_CHECK_RUNNER_ROLE`` is unset or names the shared
    ``VAULT_OIDC_ROLE``. Without a principal the runner has no token to log
    in to Vault with, and a Vault-free install has nothing to bound, so both
    start as before.
    """
    settings = get_settings()
    if not (settings.check_runner_client_id and settings.check_runner_client_secret):
        return None
    if settings.vault_addr is None:
        return None
    role = (settings.vault_check_runner_role or "").strip()
    if role and role != settings.vault_oidc_role:
        return None
    return (
        "the check runner has a service principal (CHECK_RUNNER_CLIENT_ID) on a "
        "Vault install, but VAULT_CHECK_RUNNER_ROLE does not name a role of its "
        "own. Create a Vault role bounded to the secrets Sensors read and set "
        "VAULT_CHECK_RUNNER_ROLE to it (docs/cross-repo/vault-provisioning.md, "
        '"Bounding the check-runner principal").'
    )


async def _runner_loop() -> None:
    """The forever loop: sleep one cadence, tick, repeat.

    Sleep-then-tick so the first tick after process start is delayed by one
    cadence -- letting the rest of the lifespan eager-init complete before the
    loop touches the DB (mould:
    :func:`meho_backplane.memory.expiry._sweeper_loop`). Per-tick ``try`` /
    ``except`` so a transient failure (DB blip, advisory-lock query error) is
    logged and the loop continues; ``CancelledError`` propagates so lifespan
    shutdown stops the task cleanly.

    The loop does not start when :func:`sensor_runner_refusal` gives a
    reason: it logs ``sensor_runner_refused`` and returns, so no Sensor is
    evaluated and the watchdog reports the runner as stalled.
    """
    refusal = sensor_runner_refusal()
    if refusal is not None:
        _log().error("sensor_runner_refused", reason=refusal)
        return
    interval = get_settings().sensor_runner_tick_interval_seconds
    _log().info("sensor_runner_started", interval_seconds=interval)
    while True:
        await asyncio.sleep(get_settings().sensor_runner_tick_interval_seconds)
        try:
            await run_one_sensor_tick()
        except asyncio.CancelledError:
            raise
        except Exception:
            _log().warning("sensor_runner_tick_failed", exc_info=True)
        note_loop_tick("sensor_runner", get_settings().sensor_runner_tick_interval_seconds)


def start_sensor_runner() -> asyncio.Task[None]:
    """Start the background runner loop and return its task handle.

    Registered in :func:`meho_backplane.main.lifespan` behind the
    ``SENSOR_RUNNER_ENABLED`` setting. The returned task is cancelled on
    lifespan shutdown; :func:`stop_sensor_runner` awaits the cancellation.
    Returning the task keeps a strong reference alive so it is not GC'd
    mid-flight (the "Task was destroyed but it is pending!" warning the
    lifecycle test bars). Mould:
    :func:`meho_backplane.memory.expiry.start_memory_expiry_sweeper`.
    """
    return asyncio.create_task(_runner_loop(), name="sensor-runner")


async def stop_sensor_runner(task: asyncio.Task[None]) -> None:
    """Cancel the runner loop + every outstanding evaluation, await their unwind.

    Cancels the tick loop first, then every in-flight evaluation task so no
    backgrounded op dispatch outlives the shutdown (leaving a "Task was
    destroyed but it is pending!" warning or an in-flight session racing the
    engine-pool teardown). Swallows the expected :class:`asyncio.CancelledError`
    on each; any other exception during unwind propagates so a broken shutdown
    is visible. Mould:
    :func:`meho_backplane.memory.expiry.stop_memory_expiry_sweeper`.
    """
    task.cancel()
    with contextlib.suppress(asyncio.CancelledError):
        await task
    outstanding = [t for t in _IN_FLIGHT.values() if not t.done()]
    for evaluation in outstanding:
        evaluation.cancel()
    for evaluation in outstanding:
        with contextlib.suppress(asyncio.CancelledError):
            await evaluation
    _IN_FLIGHT.clear()
