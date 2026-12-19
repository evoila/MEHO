# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""``/api/v1/checks/*`` — the gateway assignment + result-ingest REST surface.

Initiative #2415 (#2499). Three routes mounted under ``/api/v1/checks/`` —
inside the runner route cage
(:data:`~meho_backplane.middleware.RUNNER_ALLOWED_PATH_PREFIXES`), so a
``principal_kind=runner`` token may reach them (and only them + the
long-poll gateway plane):

* ``PUT /api/v1/checks/assignment/{runner}`` — **tenant-admin**-authenticated
  (:func:`~meho_backplane.auth.rbac.require_role` at ``TENANT_ADMIN``: a
  person decides what a runner checks, the same tier as sensor and dashboard
  authoring). The caller must be a person: a service, agent or runner login
  gets 403 ``human_principal_required``. Full-document replace of a
  runner's assignment. Each item is validated at create time (target
  resolves, op resolves to an enabled ``safety_level == 'safe'``
  descriptor); a failing item is a structured 422 and nothing is stored.

* ``GET /api/v1/checks/assignment?runner=…[&known_version=…]`` —
  **runner**-authenticated (:func:`~meho_backplane.auth.runner_guard.require_runner`
  + :func:`~meho_backplane.auth.runner_guard.assert_runner_scope`, so a
  runner fetches only its own assignment). Returns a
  :class:`~meho_backplane.runner.wire.RunnerAssignment` with per-item
  resolved target descriptors + ``handler_ref`` / ``safety_level`` /
  principal context, materialised from live rows. ``known_version`` echoing
  the current digest yields ``304 Not Modified`` with an empty body.

* ``POST /api/v1/checks/results`` — **runner**-authenticated
  (own-results-only). Idempotent batch ingest keyed on
  ``(tenant, runner, result_uid)``; ``received_at`` is central-stamped.

All authorization stays central (Initiative #2415 principle): the runner
never self-authorizes. The wire shapes are the ones
:mod:`meho_backplane.runner.wire` defines — one schema on both ends by
construction.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Annotated, Final
from uuid import UUID

import structlog
from fastapi import APIRouter, Depends, Header, HTTPException, Path, Query
from fastapi import status as http_status
from fastapi.responses import Response

from meho_backplane.api.v1._errors import http_for, register_error
from meho_backplane.auth.operator import Operator, TenantRole
from meho_backplane.auth.rbac import ensure_human_principal, require_role
from meho_backplane.auth.runner_guard import (
    assert_runner_scope,
    require_runner,
    runner_package_set,
    runner_wire_version,
)
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.gateway import assignment_service
from meho_backplane.gateway.deadman import clear_runner_stale
from meho_backplane.gateway.errors import (
    AssignmentOpNotSafeError,
    AssignmentOpUnknownError,
    AssignmentTargetUnknownError,
    AssignmentValidationError,
)
from meho_backplane.gateway.repository import ingest_results, lock_assignment_row
from meho_backplane.gateway.runner_checks import (
    SetAsideNotSavedError,
    error_class_only,
    ingest_and_count,
    mark_left_off_sensors,
    record_set_aside,
    screen_batch,
)
from meho_backplane.gateway.schemas import (
    AssignmentDocument,
    AssignmentDocumentResponse,
    ResultIngestResponse,
)
from meho_backplane.middleware import verify_jwt_and_bind
from meho_backplane.runner import wire
from meho_backplane.runner.result_clean import clean_result
from meho_backplane.settings import get_settings

__all__ = ["router"]

_log = structlog.get_logger(__name__)

router = APIRouter(prefix="/api/v1/checks", tags=["checks"])

#: Module-level Depends closures — required to satisfy ruff B008 (calls in
#: default argument positions are disallowed). Same shape as
#: :mod:`meho_backplane.api.v1.scheduler`.
_require_tenant_admin = Depends(require_role(TenantRole.TENANT_ADMIN))
_require_runner = Depends(require_runner())
_runner_wire_version = Depends(runner_wire_version)
_runner_package_set = Depends(runner_package_set)

_ASSIGNMENT_NEEDS_PERSON: Final[str] = (
    "only a person decides what a runner checks. A person with the tenant_admin "
    "role sends the assignment with their own sign-in."
)


def _require_person(operator: Operator = Depends(verify_jwt_and_bind)) -> Operator:
    """Refuse a service, agent or runner login before an assignment is stored."""
    ensure_human_principal(operator, remediation=_ASSIGNMENT_NEEDS_PERSON)
    return operator


#: Canonical op ids bound into ``audit_op_id`` per route (greppable; a typo
#: surfaces as a mis-classified broadcast rather than a silent 500).
_CHECKS_OP_IDS: Final[dict[str, str]] = {
    "put_assignment": "checks.assignment.put",
    "get_assignment": "checks.assignment.get",
    "post_results": "checks.results.post",
}


# The gateway authoring errors surface as HTTPValidationError-conformant
# 422s (``detail[0].type`` carries the machine-readable code) so the
# generated CLI client deserialises them — the api/v1/_errors mould.
register_error(
    AssignmentTargetUnknownError,
    status=http_status.HTTP_422_UNPROCESSABLE_CONTENT,
    type_tag="assignment_target_unknown",
    loc=("body", "items"),
)
register_error(
    AssignmentOpUnknownError,
    status=http_status.HTTP_422_UNPROCESSABLE_CONTENT,
    type_tag="assignment_op_unknown",
    loc=("body", "items"),
)
register_error(
    AssignmentOpNotSafeError,
    status=http_status.HTTP_422_UNPROCESSABLE_CONTENT,
    type_tag="assignment_op_not_safe",
    loc=("body", "items"),
)


@router.put(
    "/assignment/{runner}",
    response_model=AssignmentDocumentResponse,
    dependencies=[Depends(_require_person)],
)
async def put_assignment(
    runner: Annotated[str, Path(min_length=1)],
    body: AssignmentDocument,
    operator: Annotated[Operator, _require_tenant_admin],
) -> AssignmentDocumentResponse:
    """Replace runner *runner*'s assignment document (a person with tenant_admin).

    A service, agent or runner login gets 403 ``human_principal_required``
    and nothing is stored.

    Validates every authored item before storing; a failing item is a
    structured 422 (``assignment_target_unknown`` / ``assignment_op_unknown``
    / ``assignment_op_not_safe``) and nothing is written.
    """
    structlog.contextvars.bind_contextvars(
        audit_op_id=_CHECKS_OP_IDS["put_assignment"],
        audit_op_class="write",
        row_is_audit_query=False,
    )
    sessionmaker = get_sessionmaker()
    async with sessionmaker() as session:
        try:
            await assignment_service.store_assignment(
                session,
                tenant_id=operator.tenant_id,
                runner_name=runner,
                document=body,
            )
        except AssignmentValidationError as exc:
            raise http_for(exc) from exc
        await session.commit()
    return AssignmentDocumentResponse(runner=runner, items=list(body.items))


@router.get("/assignment", response_model=wire.RunnerAssignment)
async def get_assignment(
    operator: Annotated[Operator, _require_runner],
    runner: Annotated[str, Query(min_length=1)],
    wire_version: Annotated[str, _runner_wire_version],
    package_set: Annotated[str, _runner_package_set],
    known_version: Annotated[str | None, Query()] = None,
    features: Annotated[str | None, Header(alias=wire.FEATURES_HEADER)] = None,
) -> wire.RunnerAssignment | Response:
    """Return runner *runner*'s versioned assignment (runner-authenticated).

    A runner may fetch only its own assignment
    (:func:`assert_runner_scope`). A runner on another wire version gets a
    409 that names both versions. Work for a connector package is left out
    when the runner's package set differs from central's (#5038). The work
    of a counted check goes only to a runner that names
    ``scheduled-checks`` in its ``X-MEHO-Runner-Features`` header.
    ``known_version`` matching the current
    content digest yields ``304 Not Modified`` (empty body); the runner
    keeps its cache.
    """
    structlog.contextvars.bind_contextvars(
        audit_op_id=_CHECKS_OP_IDS["get_assignment"],
        audit_op_class="read",
        row_is_audit_query=False,
    )
    sessionmaker = get_sessionmaker()
    async with sessionmaker() as session:
        await assert_runner_scope(
            operator,
            runner_name=runner,
            session=session,
            wire_version=wire_version,
            package_set=package_set,
        )
        left_off: dict[UUID, str] = {}
        assignment = await assignment_service.materialize_assignment(
            session,
            tenant_id=operator.tenant_id,
            runner_name=runner,
            principal=_principal_from_operator(operator),
            runner_package_set=package_set,
            runner_features=frozenset(
                word.strip() for word in (features or "").split(",") if word.strip()
            ),
            left_off=left_off,
        )
    if left_off:
        await mark_left_off_sensors(
            tenant_id=operator.tenant_id, runner_name=runner, left_off=left_off
        )
    if known_version is not None and known_version == assignment.assignment_version:
        return Response(status_code=http_status.HTTP_304_NOT_MODIFIED)
    return assignment


async def _record_set_aside(tenant_id: UUID, batch: wire.RunnerResultBatch) -> None:
    """Record the set-aside notices of *batch*; a save that fails is a 503."""
    try:
        await record_set_aside(
            tenant_id=tenant_id,
            runner_name=batch.runner_id,
            notices=list(batch.set_aside),
            total=batch.set_aside_total,
            last_at=batch.set_aside_last_at,
            skipped=batch.set_aside_skipped,
        )
    except SetAsideNotSavedError as exc:
        raise HTTPException(
            status_code=http_status.HTTP_503_SERVICE_UNAVAILABLE,
            detail={"code": "set_aside_not_saved"},
        ) from exc


@router.post("/results", response_model=ResultIngestResponse, response_model_exclude_none=True)
async def post_results(
    batch: wire.RunnerResultBatch,
    operator: Annotated[Operator, _require_runner],
    wire_version: Annotated[str, _runner_wire_version],
    package_set: Annotated[str, _runner_package_set],
) -> ResultIngestResponse:
    """Ingest a runner's result batch idempotently (runner-authenticated).

    The runner submits only its own results (``batch.runner_id`` is the
    runner name; :func:`assert_runner_scope` binds it to the token's
    ``runner_id``). ``received_at`` is central-stamped; re-posts from the
    runner's retry spool are deduped by ``result_uid``. When MEHO cannot save
    the set-aside notices of the batch, it answers 503 with the code
    ``set_aside_not_saved``; the results of the batch are stored.
    """
    structlog.contextvars.bind_contextvars(
        audit_op_id=_CHECKS_OP_IDS["post_results"],
        audit_op_class="write",
        row_is_audit_query=False,
    )
    sessionmaker = get_sessionmaker()
    async with sessionmaker() as session:
        await assert_runner_scope(
            operator,
            runner_name=batch.runner_id,
            session=session,
            wire_version=wire_version,
            package_set=package_set,
        )
        results = [error_class_only(item) for item in batch.results]
        if get_settings().runner_checks_enabled:
            # Clear the stale mark first, under the runner's row lock, then
            # store and count each result in its own transaction.
            await lock_assignment_row(
                session, tenant_id=operator.tenant_id, runner_name=batch.runner_id
            )
            await clear_runner_stale(
                session, tenant_id=operator.tenant_id, runner_name=batch.runner_id
            )
            await session.commit()
            received_at = datetime.now(UTC)
            screened = screen_batch(results, received_at, runner_name=batch.runner_id)
            accepted, duplicates = await ingest_and_count(
                tenant_id=operator.tenant_id,
                runner_name=batch.runner_id,
                screened=screened,
                received_at=received_at,
            )
            if (
                batch.set_aside
                or batch.set_aside_skipped
                or batch.set_aside_total is not None
                or batch.set_aside_last_at is not None
            ):
                # Also a post that only carries the runner's count: the
                # runner sends its count once after each start.
                await _record_set_aside(operator.tenant_id, batch)
            if screened.refused and len(screened.refused) == len(results):
                raise HTTPException(
                    status_code=http_status.HTTP_422_UNPROCESSABLE_CONTENT,
                    detail={
                        "code": "results_refused",
                        "refused": [entry.model_dump() for entry in screened.refused],
                    },
                )
            return ResultIngestResponse(
                accepted=accepted, duplicates=duplicates, refused=screened.refused or None
            )
        # With the switch off, no Sensor names the connector: clean each
        # answer by the default rules before it is stored.
        tenant = str(operator.tenant_id)
        accepted, duplicates = await ingest_results(
            session,
            tenant_id=operator.tenant_id,
            runner_name=batch.runner_id,
            results=[clean_result(item, connector_id=None, tenant=tenant) for item in results],
        )
        # Recovery clear seam (#2501): an accepted result batch proves the
        # runner is alive and reporting, so reset any dead-man flip marker
        # the central sweeper set. The sweeper only ever flips; this is the
        # only clear path. Idempotent when the runner was never flipped.
        await clear_runner_stale(session, tenant_id=operator.tenant_id, runner_name=batch.runner_id)
        await session.commit()
    return ResultIngestResponse(accepted=accepted, duplicates=duplicates)


def _principal_from_operator(operator: Operator) -> wire.RunnerPrincipal:
    """Project the authenticated runner operator into the wire principal context.

    Rides on each work item so the runner reconstructs a read-only
    ``Operator`` locally without minting a token (the op was authorized
    centrally).
    """
    return wire.RunnerPrincipal(
        sub=operator.sub,
        tenant_id=operator.tenant_id,
        tenant_role=operator.tenant_role,
        principal_kind=operator.principal_kind,
    )
