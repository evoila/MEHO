# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Pydantic wire shapes for the Sensor admin surface (#2503).

Wire shapes the REST + MCP + CLI surfaces share for the ``sensor`` entity
(Initiative #2416, parent goal #221). Mirrors the
:mod:`meho_backplane.scheduler.schemas` posture: frozen models
(``frozen=True``) so a request body cannot drift from the value validated
on the way in, and a model-level validator that enforces the DB's cadence
discriminated-union invariant (``ck_sensor_cadence_fields``) at the
boundary -- a malformed body is a 422 at create, not an
:class:`~sqlalchemy.exc.IntegrityError` at flush.

The ``assertion`` field is typed with #2504's frozen
:class:`~meho_backplane.checks.assertions.AssertionSpec`: a bad select
path or an unknown comparator ``type`` surfaces as a Pydantic 422 at the
wire (the same 422 a malformed cadence gets), and the spec models are not
re-declared here.
"""

from __future__ import annotations

import json
import uuid
from datetime import datetime
from typing import Annotated, Any, Literal

from pydantic import (
    AfterValidator,
    BaseModel,
    ConfigDict,
    Field,
    field_validator,
    model_validator,
)
from pydantic.json_schema import SkipJsonSchema
from pydantic_core import PydanticCustomError

from meho_backplane.checks.assertions import AssertionSpec, CheckState
from meho_backplane.db.models import SensorCadenceKind, SensorSeverity, SensorStatus
from meho_backplane.input_refusal import FixedMessageError
from meho_backplane.operations._secret_values import REVEAL_SECRET_PARAM
from meho_backplane.scheduler.cron import is_valid_cron_expr, resolve_timezone
from meho_backplane.settings import get_settings
from meho_backplane.targets.host_name import (
    TARGET_HOST_INVALID,
    TARGET_HOST_RULE,
    is_plain_host_name,
)

__all__ = [
    "SensorConnectorFit",
    "SensorCreate",
    "SensorListResponse",
    "SensorParams",
    "SensorRead",
    "SensorResultListResponse",
    "SensorResultRead",
    "SensorResultsQuery",
]

#: Max length of an operator-supplied Sensor name. Sensors are referenced
#: by name from Dashboards (#2506); 128 chars is generous for a handle and
#: bounds an adversarial caller from smuggling a multi-kilobyte string.
_NAME_MAX_LENGTH = 128

#: Max length of a ``connector_id`` / ``op_id`` string. Bounded to keep an
#: adversarial caller from smuggling a large blob past the validator; the
#: real gate is the descriptor lookup, which just misses cleanly.
_CONNECTOR_ID_MAX_LENGTH = 256
_OP_ID_MAX_LENGTH = 256

#: Max length of a cron expression (mirrors the scheduler's cap).
_CRON_EXPR_MAX_LENGTH = 128

#: Max length of an IANA timezone name (mirrors the scheduler's cap).
_TIMEZONE_MAX_LENGTH = 64

#: Max length of an identity-sub string (mirrors the scheduler's cap).
_IDENTITY_SUB_MAX_LENGTH = 256

#: Interval-cadence bounds. Sub-minute is allowed (the interval-tick path
#: #2505 drives), floored at 5 s so a runaway sensor cannot hammer a
#: target every second, capped at one day.
_INTERVAL_SECONDS_MIN = 5
_INTERVAL_SECONDS_MAX = 86400

#: Serialized-size cap on the assertion spec. The spec models are already
#: bounded (one select + one typed comparator), but an ``in`` comparator
#: with a huge ``values`` list, or a deeply-padded payload, is capped so a
#: sensor row cannot carry an unbounded blob. 8 KiB is comfortably above
#: any realistic bounded assertion.
_ASSERTION_MAX_SERIALIZED_BYTES = 8192

#: Confirmation-retry bounds (#2799). ``retry_times`` is capped at 5 --
#: Nagios deployments rarely exceed ``max_check_attempts`` 3-5, and each
#: retry adds a full backoff to worst-case detection latency.
#: ``retry_backoff_seconds`` is floored at 5 s (the same
#: hammer-the-target floor as ``interval_seconds``) and capped at 300 s
#: (a confirmation slower than that should just ride the cadence).
_RETRY_TIMES_MAX = 5
_RETRY_BACKOFF_SECONDS_MIN = 5
_RETRY_BACKOFF_SECONDS_MAX = 300


def _refuse_reveal_secret(params: dict[str, object]) -> dict[str, object]:
    """Refuse Sensor params that carry ``reveal_secret``.

    A Sensor runs on a schedule with no person at the call, and it stores
    what it reads where operators, agents and service logins can see it.
    So a Sensor always gets the default view with hidden values. The
    runner also takes the flag off the params of a stored Sensor before
    each run.
    """
    if REVEAL_SECRET_PARAM in params:
        raise FixedMessageError(
            f"a sensor cannot use {REVEAL_SECRET_PARAM}; remove it from params. "
            "A sensor always reads the default view, with secret values hidden"
        )
    return params


#: The ``params`` of a Sensor: free-form, without ``reveal_secret``.
SensorParams = Annotated[dict[str, object], AfterValidator(_refuse_reveal_secret)]


def hide_runner_name(value: str | None) -> bool:
    """True when an answer leaves ``runner_name`` out.

    It is left out when no runner runs the check: the name is not set, or
    ``RUNNER_CHECKS_ENABLED`` is off (then the central check loop runs it).
    """
    return value is None or not get_settings().runner_checks_enabled


#: Schema mark that makes the generated Go client leave an unset field out
#: of the JSON it sends and prints (``omitempty``), so the field appears on
#: the wire only when it has a value.
OMIT_WHEN_UNSET: dict[str, Any] = {"x-omitempty": True}


def _estate_graph_off(_value: object) -> bool:
    """``True`` while ``TOPOLOGY_ESTATE_GRAPH`` is off: the answer leaves the field out."""
    return not get_settings().topology_estate_graph


class SensorCreate(BaseModel):
    """Request body for ``POST /api/v1/sensors``.

    Discriminated by *cadence_kind*: exactly one of ``interval_seconds``
    (interval cadence, 5..86400 s) / ``cron_expr`` + ``timezone`` (cron
    cadence) must be set, matching the DB-side ``ck_sensor_cadence_fields``
    invariant. The :meth:`_validate_cadence_and_assertion` validator
    enforces this at the wire, validates the cron expression + timezone
    exactly as :mod:`meho_backplane.scheduler.schemas` does, and caps the
    serialized assertion size.

    ``status`` is deliberately **not** a field: sensors are
    set-at-create-only (like scheduled triggers), and a row is only ever
    parked (``status='paused'``) by #2505's runner, never at create. With
    ``extra="forbid"`` a body carrying ``status`` is a 422.

    *identity_sub* defaults to ``"__sensor__"`` (the sentinel #2505's
    runner dispatches under). It is the ``sub`` every scheduled dispatch is
    audit-attributed to (``AuditLog.operator_sub`` / broadcast
    ``principal_sub``), so :meth:`SensorAdminService.create` accepts only the
    sentinel or the creating operator's own sub -- any other value is refused
    with ``sensor_identity_sub_forbidden`` (#2699). The wire model only
    length-caps it here; the ownership check lives at the service choke point
    because Pydantic has no access to the authenticated operator.
    *tenant_id* (optional) lets a platform-admin caller target another tenant;
    the boundary enforces the RBAC.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    name: Annotated[str, Field(min_length=1, max_length=_NAME_MAX_LENGTH)]
    connector_id: Annotated[str, Field(min_length=1, max_length=_CONNECTOR_ID_MAX_LENGTH)]
    op_id: Annotated[str, Field(min_length=1, max_length=_OP_ID_MAX_LENGTH)]
    target: dict[str, object] | None = None
    graph_node_id: Annotated[uuid.UUID | None, Field(json_schema_extra=OMIT_WHEN_UNSET)] = None
    graph_node: Annotated[
        str | None, Field(min_length=1, max_length=256, json_schema_extra=OMIT_WHEN_UNSET)
    ] = None
    params: SensorParams = Field(default_factory=dict)
    assertion: AssertionSpec
    cadence_kind: SensorCadenceKind
    interval_seconds: Annotated[
        int | None,
        Field(default=None, ge=_INTERVAL_SECONDS_MIN, le=_INTERVAL_SECONDS_MAX),
    ] = None
    cron_expr: Annotated[str | None, Field(max_length=_CRON_EXPR_MAX_LENGTH)] = None
    timezone: Annotated[str, Field(max_length=_TIMEZONE_MAX_LENGTH)] = "UTC"
    severity: SensorSeverity = SensorSeverity.CRITICAL
    for_seconds: Annotated[int, Field(ge=0)] = 0
    retry_times: Annotated[int, Field(ge=0, le=_RETRY_TIMES_MAX)] = 0
    retry_backoff_seconds: Annotated[
        int,
        Field(ge=_RETRY_BACKOFF_SECONDS_MIN, le=_RETRY_BACKOFF_SECONDS_MAX),
    ] = 15
    identity_sub: Annotated[str, Field(max_length=_IDENTITY_SUB_MAX_LENGTH)] = "__sensor__"
    tenant_id: uuid.UUID | None = None
    #: Name of a runner of this tenant that runs the check at its site. Needs
    #: ``RUNNER_CHECKS_ENABLED``. ``None`` means the central check loop runs it.
    #: Not nullable in the schema, so a typed client leaves it out when unset.
    runner_name: (
        Annotated[str, Field(min_length=1, max_length=_NAME_MAX_LENGTH)] | SkipJsonSchema[None]
    ) = None
    #: Create the Sensor even when its connector does not fit the target's
    #: product and version. Without it such a create is refused with
    #: ``sensor_connector_mismatch``. Not stored on the row.
    force: bool = False

    @field_validator("target")
    @classmethod
    def _target_host_is_plain(cls, value: dict[str, object] | None) -> dict[str, object] | None:
        """Refuse a per-call ``fqdn`` that is not a plain host name, with one reason code."""
        if value is not None and not is_plain_host_name(value.get("fqdn")):
            raise PydanticCustomError(TARGET_HOST_INVALID, TARGET_HOST_RULE)
        return value

    @model_validator(mode="after")
    def _validate_cadence_and_assertion(self) -> SensorCreate:
        """Enforce the cadence union + validate cron / cap the assertion size.

        The DB's ``ck_sensor_cadence_fields`` CHECK is the ultimate guard;
        this validator surfaces a clean 422 at the boundary. For the cron
        cadence the expression and timezone are validated at wire time (the
        same shape :func:`meho_backplane.scheduler.schemas._require_cron_fields`
        uses) so a syntactically invalid cron string never reaches the
        repository.
        """
        if self.cadence_kind == SensorCadenceKind.INTERVAL:
            if self.interval_seconds is None:
                raise ValueError("interval cadence requires interval_seconds")
            if self.cron_expr is not None:
                raise ValueError("interval cadence must leave cron_expr null")
        elif self.cadence_kind == SensorCadenceKind.CRON:
            if not self.cron_expr:
                raise ValueError("cron cadence requires cron_expr")
            if self.interval_seconds is not None:
                raise ValueError("cron cadence must leave interval_seconds null")
            if not is_valid_cron_expr(self.cron_expr):
                raise ValueError(f"invalid cron expression: {self.cron_expr!r}")
            # ``resolve_timezone`` raises InvalidTimezoneError (a ValueError
            # subclass) on an unknown IANA name; let it propagate as 422.
            resolve_timezone(self.timezone)
        # Cap the serialized assertion so a bounded-but-padded spec cannot
        # carry an unbounded blob onto the row.
        serialized = json.dumps(self.assertion.model_dump(mode="json"))
        if len(serialized.encode("utf-8")) > _ASSERTION_MAX_SERIALIZED_BYTES:
            raise ValueError(
                f"assertion exceeds the {_ASSERTION_MAX_SERIALIZED_BYTES}-byte serialized cap",
            )
        if self.graph_node_id is not None and self.graph_node is not None:
            raise ValueError("pass either graph_node_id or graph_node, not both")
        return self


class SensorConnectorFit(BaseModel):
    """How a Sensor's connector fits its target, checked each time it is read.

    MEHO reads the target's detected product and version (the last probe,
    else the version an operator set) and checks it against the version
    range the connector declares, with the same match the dispatcher uses
    to pick a connector for a target. ``warning`` is ``None`` when the
    connector fits, or when MEHO cannot tell (no known product or version,
    or a connector MEHO does not know). Otherwise it says in plain words
    what does not match, and ``matching_connector_id`` names the connector
    that fits the target, when there is one.
    """

    model_config = ConfigDict(frozen=True)

    target_product: str | None
    target_version: str | None
    warning: str | None = None
    matching_connector_id: str | None = None


class SensorRead(BaseModel):
    """Response shape for one ``sensor`` row.

    Mirrors :class:`~meho_backplane.db.models.Sensor`'s column set,
    projected to the wire types the JSON renderer can serialise. Includes
    the latest-result projection (``last_state`` / ``last_value`` /
    ``last_evidence`` / ``last_evaluated_at`` / ``state_since``) so the
    list response carries the current status view (there is no REST
    GET-by-id -- the mould exposes none). ``frozen=True`` so a route
    handler cannot mutate the row after returning it.
    """

    model_config = ConfigDict(frozen=True)

    id: uuid.UUID
    tenant_id: uuid.UUID
    name: str
    connector_id: str
    op_id: str
    target: dict[str, object] | None
    graph_node_id: Annotated[
        uuid.UUID | None,
        Field(exclude_if=_estate_graph_off, json_schema_extra=OMIT_WHEN_UNSET),
    ] = None
    params: dict[str, object]
    assertion: dict[str, object]
    status: SensorStatus
    status_reason: str | None
    cadence_kind: SensorCadenceKind
    interval_seconds: int | None
    cron_expr: str | None
    timezone: str
    next_fire_at: datetime | None
    severity: SensorSeverity
    for_seconds: int
    retry_times: int
    retry_backoff_seconds: int
    last_state: Literal["ok", "degraded", "critical", "unknown", "skip"]
    last_value: Any
    last_evidence: dict[str, object] | None
    last_evaluated_at: datetime | None
    state_since: datetime | None
    # Soft-state window (#2799): the unconfirmed candidate state (never
    # ``skip`` -- a rollup-side derivation, not an evaluation outcome)
    # and how many consecutive readings have agreed on it. Exposed so
    # the pending window is observable, the way Prometheus exposes
    # ``pending`` alerts via ``ALERTS``.
    pending_state: Literal["ok", "degraded", "critical", "unknown"] | None
    pending_count: int
    identity_sub: str
    created_by_sub: str
    #: The runner that runs this check at its site. Left out of the answer
    #: unless it is set and ``RUNNER_CHECKS_ENABLED`` is on.
    runner_name: str | SkipJsonSchema[None] = Field(default=None, exclude_if=hide_runner_name)
    created_at: datetime
    updated_at: datetime
    # Not a column: filled by the service on list and create from the
    # target's current product and version, so a new probe shows at once.
    # ``None`` for a Sensor without a target, or one whose target MEHO
    # cannot find.
    connector_fit: SensorConnectorFit | None = None


class SensorListResponse(BaseModel):
    """Unified list envelope for ``GET /api/v1/sensors``.

    The `{items, next_cursor}` shape codified in
    ``docs/codebase/api-shape-conventions.md`` §2. The listing is not
    cursor-paginated (``limit`` / ``offset`` truncate), so ``next_cursor``
    is always ``None`` but present so the endpoint can grow pagination
    later without a further breaking change.
    """

    model_config = ConfigDict(frozen=True)

    items: list[SensorRead]
    next_cursor: str | None = None


#: Re-exported sentinel status literal for query-string filter handling at
#: the REST boundary. A consumer can pass ``status=active|paused``; the
#: route validates against this Literal so a typo surfaces as 422.
SensorStatusFilter = Literal["active", "paused"]

#: Re-exported sentinel cadence-kind literal for query-string filtering.
SensorCadenceFilter = Literal["interval", "cron"]


# ---------------------------------------------------------------------------
# Per-tick evidence trend query (#2756)
# ---------------------------------------------------------------------------

#: Default / max page size for the evidence trend query. Mirrors the sensor
#: list bounds (``SensorAdminService.DEFAULT_LIST_LIMIT`` / ``MAX_LIST_LIMIT``)
#: for surface consistency; larger windows page via the keyset ``cursor``.
_RESULTS_DEFAULT_LIMIT = 100
_RESULTS_MAX_LIMIT = 500


class SensorResultRead(BaseModel):
    """Response shape for one ``sensor_results`` evidence row (#2756).

    Mirrors :class:`~meho_backplane.db.models.SensorResult`, projected to the
    wire types the JSON renderer serialises: the raw ``(evaluated_at, state,
    value, evidence, reason)`` the runner computed, plus the owning
    ``sensor_id``. ``frozen=True`` so a route handler cannot mutate a row after
    returning it.
    """

    model_config = ConfigDict(frozen=True)

    sensor_id: uuid.UUID
    evaluated_at: datetime
    state: Literal["ok", "degraded", "critical", "unknown", "skip"]
    value: Any
    evidence: dict[str, object] | None
    reason: str | None


class SensorResultListResponse(BaseModel):
    """Response envelope for ``GET /api/v1/sensors/{sensor_id}/results``.

    The ``{items, next_cursor}`` keyset-pagination shape (#2742): ``items`` is
    the page of evidence rows in ``evaluated_at ASC`` order; ``next_cursor`` is
    the opaque continuation token to pass back as ``?cursor=`` for the next
    page, or ``null`` when this is the final page. No aggregate / rollup fields
    -- the client aggregates raw rows (#2756's determinism bound).
    """

    model_config = ConfigDict(frozen=True)

    items: list[SensorResultRead]
    next_cursor: str | None = None


class SensorResultsQuery(BaseModel):
    """Query-parameter model for the evidence trend query (#2756).

    ``extra="forbid"`` is load-bearing: FastAPI otherwise silently ignores
    unknown query parameters, but the task pins "no aggregation knobs" -- an
    unknown filter (``smoothing=``, ``downsample=``, ``aggregate=``) must be
    *rejected* with a 422, not quietly dropped. Binary filters only: an exact
    ``state``, an inclusive ``[from, to]`` window, a bounded ``limit``, and the
    opaque keyset ``cursor``. ``from`` is aliased because it is a Python
    keyword. All optional except the implicit path ``sensor_id``.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    from_: datetime | None = Field(default=None, alias="from")
    to: datetime | None = None
    state: CheckState | None = None
    limit: int = Field(default=_RESULTS_DEFAULT_LIMIT, ge=1, le=_RESULTS_MAX_LIMIT)
    cursor: str | None = None
