# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""``/api/v1/settings`` -- the settings file: export, import (with preview), history.

The design is ``core.md`` §5; the file, the endpoints and the table are in
``docs/codebase/settings.md``. The work is in
:mod:`meho_backplane.instance_settings.service`; this module maps it to HTTP.

* ``GET /api/v1/settings/export`` -- the file, built from the live state
  (``application/yaml``).
* ``POST /api/v1/settings/import?preview=true`` -- every mistake as one
  sentence plus the diff (added / changed / not in file). Writes nothing and
  calls no outside system.
* ``POST /api/v1/settings/import`` -- add or update, never delete. 422 with
  the same body as the preview when the file has mistakes. 403 for a call
  with a token when the file adds or changes a target: only a person in the
  web console writes targets at once, as on ``/api/v1/targets``. The same
  403 when the file turns on ``run_approval_target_kinds`` or turns off
  ``announce_gate_enabled`` (:mod:`~meho_backplane.instance_settings.console_only`).
* ``GET /api/v1/settings/history`` -- the revisions, newest first.
* ``POST /api/v1/settings/conventions-drift`` -- compare a file that holds
  only conventions with the tenant's operational conventions: added, changed,
  only in MEHO. Writes nothing. The tenant wiki's CI job calls it with a login
  that may run this check and nothing else (``conventions_drift_only``).

Who may call: all four need a login (401 without a token). Export, import and
history need ``tenant_admin`` or ``platform_admin``; every other role gets 403
``insufficient_role``. A ``tenant_admin`` works on their own tenant only; a
file that names another tenant or more than one needs ``platform_admin``. The
import (preview included) is a human-only verb: a machine principal gets 403,
so the revision's ``actor_sub`` is always a real person. The all-tenant export
and the all-tenant history belong to a ``platform_admin`` who is a person too:
a machine principal (agent, service, runner) exports and sees its own tenant,
also when its token carries the platform-admin claim.

Operator-plane only (REST + the ``meho settings`` CLI from #4048): no MCP tool.
"""

from __future__ import annotations

from datetime import datetime
from typing import Annotated, Any, Final
from uuid import UUID

import structlog
from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from fastapi.responses import JSONResponse, Response
from pydantic import BaseModel, ConfigDict
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from meho_backplane.auth.operator import Operator, TenantRole, is_human_principal
from meho_backplane.auth.rbac import authorize_tenant_scope, ensure_human_principal
from meho_backplane.db.engine import get_session
from meho_backplane.db.models import Tenant
from meho_backplane.instance_settings.attempt_audit import bind_attempt, drop_saved_change_keys
from meho_backplane.instance_settings.conventions_drift import check_conventions_drift
from meho_backplane.instance_settings.schema import MAX_FILE_BYTES
from meho_backplane.instance_settings.service import (
    ImportPlan,
    SettingsExportRefusedError,
    SettingsForbiddenError,
    apply_import,
    build_plan,
    dump_settings_yaml,
    export_settings,
    list_history,
)
from meho_backplane.middleware import verify_jwt_and_bind

__all__ = ["router"]

router = APIRouter(prefix="/api/v1/settings", tags=["settings"])

_OP_ID_EXPORT: Final[str] = "settings.export"
_OP_ID_PREVIEW: Final[str] = "settings.import.preview"
_OP_ID_IMPORT: Final[str] = "settings.import"
_OP_ID_HISTORY: Final[str] = "settings.history"
_OP_ID_CONVENTIONS_DRIFT: Final[str] = "settings.conventions_drift"


def _require_settings_admin(operator: Operator = Depends(verify_jwt_and_bind)) -> Operator:
    """``tenant_admin`` or ``platform_admin``; anyone else gets 403 ``insufficient_role``."""
    if operator.effective_tenant_role == TenantRole.TENANT_ADMIN:
        return operator
    structlog.get_logger(__name__).warning(
        "settings_insufficient_role",
        operator_sub=operator.sub,
        tenant_role=operator.tenant_role.value,
    )
    raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="insufficient_role")


def _require_human_settings_admin(
    operator: Operator = Depends(verify_jwt_and_bind),
) -> Operator:
    """The import's gate: a person first (403 ``human_principal_required``), then the role.

    The human check runs first so a machine principal learns the real reason,
    even though its role is capped below ``tenant_admin`` as well.
    """
    ensure_human_principal(operator)
    return _require_settings_admin(operator)


_settings_admin = Depends(_require_settings_admin)
_human_settings_admin = Depends(_require_human_settings_admin)


class SettingsImportResponse(BaseModel):
    """The preview and the apply answer: plain JSON, the mistakes and the diff.

    ``diff`` has one entry per section (``tenants``, ``policies``,
    ``conventions``, ``targets``), each with ``added``, ``changed`` (``before``
    and ``after``) and ``not_in_file`` lists. It is ``null`` when the file has
    mistakes. On an apply, ``diff`` is what actually changed, ``failed`` lists
    the items that could not be written (the rest were), and ``revision_id`` is
    the new revision (``null`` when nothing changed).
    """

    model_config = ConfigDict(frozen=True)

    preview: bool
    ok: bool
    mistakes: list[str]
    warnings: list[str]
    diff: dict[str, Any] | None
    applied: bool = False
    revision_id: UUID | None = None
    failed: list[str] = []


class SettingsRevision(BaseModel):
    """One ``instance_settings_revision`` row, with its diff worked out on read."""

    model_config = ConfigDict(frozen=True)

    id: UUID
    ts: datetime
    actor_sub: str
    audit_id: UUID
    file_sha256: str
    api_version: str
    exported_from: dict[str, Any] | None
    summary: dict[str, Any]
    diff: dict[str, Any]


def _plan_response(plan: ImportPlan, *, preview: bool) -> SettingsImportResponse:
    return SettingsImportResponse(
        preview=preview,
        ok=not plan.mistakes,
        mistakes=plan.mistakes,
        warnings=plan.warnings,
        diff=plan.diff,
    )


async def _read_file(request: Request) -> bytes:
    content = await request.body()
    if len(content) > MAX_FILE_BYTES:
        raise HTTPException(
            status_code=status.HTTP_413_CONTENT_TOO_LARGE,
            detail=f"The file is larger than {MAX_FILE_BYTES // (1024 * 1024)} MiB.",
        )
    return content


_IMPORT_BODY: Final[dict[str, Any]] = {
    "requestBody": {
        "required": True,
        "description": "The meho-settings.yaml file, as sent (YAML; JSON is valid YAML).",
        "content": {"application/yaml": {"schema": {"type": "string"}}},
    }
}


@router.get(
    "/export",
    response_class=Response,
    # No schema on purpose: the body is a whole YAML file. With ``type: string``
    # oapi-codegen would generate a YAML decode into a Go string, which fails on
    # a mapping and needs gopkg.in/yaml.v2; without a schema the CLI client
    # hands back the raw bytes, which is what saving the file needs.
    responses={200: {"content": {"application/yaml": {}}}},
)
async def export(
    operator: Annotated[Operator, _settings_admin],
    session: Annotated[AsyncSession, Depends(get_session)],
    tenant_id: Annotated[UUID | None, Query()] = None,
) -> Response:
    """Build ``meho-settings.yaml`` from the live state.

    A ``tenant_admin`` gets their own tenant. A ``platform_admin`` who is a
    person gets every tenant, or the one named by ``tenant_id``. A machine
    principal gets its own tenant, with or without the platform-admin claim
    (the same rule as :func:`authorize_tenant_scope`). 409
    ``settings_export_refused`` when stored data holds a secret; ``mistakes``
    names each path.
    """
    structlog.contextvars.bind_contextvars(
        audit_op_id=_OP_ID_EXPORT, audit_op_class="read", row_is_audit_query=False
    )
    if tenant_id is not None:
        tenant_ids = [authorize_tenant_scope(operator, tenant_id)]
    elif operator.platform_admin and is_human_principal(operator):
        tenant_ids = list((await session.execute(select(Tenant.id))).scalars())
    else:
        tenant_ids = [operator.tenant_id]
    try:
        document = await export_settings(session, tenant_ids)
    except SettingsExportRefusedError as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail={"kind": "settings_export_refused", "mistakes": exc.mistakes},
        ) from exc
    return Response(
        content=dump_settings_yaml(document),
        media_type="application/yaml",
        headers={"Content-Disposition": 'attachment; filename="meho-settings.yaml"'},
    )


@router.post("/import", response_model=SettingsImportResponse, openapi_extra=_IMPORT_BODY)
async def import_settings(
    request: Request,
    operator: Annotated[Operator, _human_settings_admin],
    session: Annotated[AsyncSession, Depends(get_session)],
    preview: Annotated[bool, Query()] = False,
) -> SettingsImportResponse | JSONResponse:
    """Check the file and either show what it would change or apply it.

    ``?preview=true`` changes nothing. Without it the import adds or updates
    (never deletes) in one transaction, or answers 422 with the mistakes and
    writes nothing. A file that adds or changes a target applies only for a
    person in the web console; a call with a token gets 403 and nothing is
    written, the same rule as the target routes. The same holds for a file
    that turns on ``run_approval_target_kinds`` or turns off
    ``announce_gate_enabled``.
    """
    content = await _read_file(request)
    keys_before = set(structlog.contextvars.get_contextvars())
    try:
        if preview:
            structlog.contextvars.bind_contextvars(
                audit_op_id=_OP_ID_PREVIEW, audit_op_class="read", row_is_audit_query=False
            )
            return _plan_response(await build_plan(session, operator, content), preview=True)

        # "read" until the service is about to write (it re-binds "write"), so
        # a refused or unchanged file leaves no write in the audit log.
        structlog.contextvars.bind_contextvars(
            audit_op_id=_OP_ID_IMPORT, audit_op_class="read", row_is_audit_query=False
        )
        bind_attempt(content)
        result = await apply_import(session, operator, content)
        await session.commit()
    except SettingsForbiddenError as exc:
        drop_saved_change_keys(keys_before)
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from exc
    except BaseException:
        # The session rolls back; the failure row names the attempt only.
        drop_saved_change_keys(keys_before)
        raise

    if result.plan.mistakes:
        body = _plan_response(result.plan, preview=False)
        return JSONResponse(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            content=body.model_dump(mode="json"),
        )
    return SettingsImportResponse(
        preview=False,
        ok=not result.failed,
        mistakes=[],
        warnings=result.plan.warnings,
        diff=result.diff,
        applied=result.applied,
        revision_id=result.revision_id,
        failed=result.failed,
    )


@router.get("/history", response_model=list[SettingsRevision])
async def history(
    operator: Annotated[Operator, _settings_admin],
    session: Annotated[AsyncSession, Depends(get_session)],
    limit: Annotated[int, Query(ge=1, le=500)] = 50,
) -> list[SettingsRevision]:
    """The settings revisions the caller may see, newest first."""
    structlog.contextvars.bind_contextvars(
        audit_op_id=_OP_ID_HISTORY, audit_op_class="read", row_is_audit_query=False
    )
    rows = await list_history(session, operator, limit=limit)
    return [SettingsRevision.model_validate(row) for row in rows]


def _require_drift_checker(operator: Operator = Depends(verify_jwt_and_bind)) -> Operator:
    """A ``conventions_drift_only`` login, or a settings admin; 403 for anyone else."""
    if operator.conventions_drift_only:
        return operator
    return _require_settings_admin(operator)


class ConventionsDriftResponse(BaseModel):
    """The drift check's answer. ``in_sync`` is true only when nothing differs.

    ``added``: ``{slug, value}``, a rule in the file that MEHO does not have.
    ``changed``: ``{slug, before, after}``, only the fields an import would
    change. ``only_in_meho``: ``{slug}``, an operational convention the file
    does not have. All three are empty when ``mistakes`` is not.
    """

    model_config = ConfigDict(frozen=True)

    ok: bool
    in_sync: bool
    mistakes: list[str]
    added: list[dict[str, Any]]
    changed: list[dict[str, Any]]
    only_in_meho: list[dict[str, Any]]


@router.post(
    "/conventions-drift", response_model=ConventionsDriftResponse, openapi_extra=_IMPORT_BODY
)
async def conventions_drift(
    request: Request,
    operator: Annotated[Operator, Depends(_require_drift_checker)],
    session: Annotated[AsyncSession, Depends(get_session)],
) -> ConventionsDriftResponse:
    """Compare a settings file that holds only conventions with the tenant's own.

    The file has one tenant block (the caller's tenant) with ``conventions``
    only, each of kind ``operational``. The answer lists what an import would
    add or change, and the operational conventions only MEHO has. Always 200
    (403 for another tenant, 413 for a body over 4 MiB). Writes nothing.
    """
    structlog.contextvars.bind_contextvars(
        audit_op_id=_OP_ID_CONVENTIONS_DRIFT, audit_op_class="read", row_is_audit_query=False
    )
    content = await _read_file(request)
    try:
        drift = await check_conventions_drift(session, operator, content)
    except SettingsForbiddenError as exc:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from exc
    structlog.contextvars.bind_contextvars(
        audit_in_sync=drift.in_sync,
        audit_added_count=len(drift.added),
        audit_changed_count=len(drift.changed),
        audit_only_in_meho_count=len(drift.only_in_meho),
    )
    return ConventionsDriftResponse(
        ok=not drift.mistakes,
        in_sync=drift.in_sync,
        mistakes=drift.mistakes,
        added=drift.added,
        changed=drift.changed,
        only_in_meho=drift.only_in_meho,
    )
