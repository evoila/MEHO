# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Routes for the ``event_source`` admin UI (#2880).

Classic server-rendered forms + POST/redirect-get, CSRF via the shared
double-submit token. Every write reuses the REST handler in
:mod:`meho_backplane.api.v1.event_source` (the ``meho_targets_register``
-> ``create_target`` reuse pattern) so persistence, tenant scoping, and
Vault secret custody are shared, not duplicated. Reads need the operator
role (:func:`~meho_backplane.ui.routes.operator_read.require_ui_read_operator`,
the same floor as the REST read). Writes set the webhook secret, so they
are for a person with ``tenant_admin``:
:func:`~meho_backplane.ui.routes.connectors.operator.resolve_person_admin_or_403`
gives a machine login (agent, service or runner) 403
``human_principal_required`` and a non-admin person 403, before the form
is read. The REST person check does not run here, because the handlers
are called as plain functions.
"""

from __future__ import annotations

import json
from enum import StrEnum
from typing import Final

import structlog
from fastapi import APIRouter, Depends, Form, HTTPException, Request, status
from fastapi.responses import HTMLResponse, RedirectResponse
from pydantic import SecretStr, ValidationError
from sqlalchemy.ext.asyncio import AsyncSession

from meho_backplane.api.v1.event_source import (
    create_event_source,
    delete_event_source,
    list_event_sources,
    update_event_source,
)
from meho_backplane.auth.operator import Operator
from meho_backplane.db.engine import get_raw_session, get_session
from meho_backplane.event_source.resolver import resolve_event_source
from meho_backplane.event_source.schemas import (
    EventSourceAuthStrategy,
    EventSourceCreate,
    EventSourceKind,
    EventSourceStatus,
    EventSourceUpdate,
)
from meho_backplane.ui.auth.middleware import UISessionContext, require_ui_session
from meho_backplane.ui.csrf import CSRF_COOKIE_NAME, mint_csrf_token
from meho_backplane.ui.routes.connectors.operator import (
    resolve_person_admin_or_403,
    resolve_role_probe,
)
from meho_backplane.ui.routes.operator_read import require_ui_read_operator
from meho_backplane.ui.templating import get_templates

__all__ = ["build_event_source_router"]

_log = structlog.get_logger(__name__)

_LIST_LIMIT = 200
_KIND_OPTIONS = [k.value for k in EventSourceKind]
_AUTH_OPTIONS = [a.value for a in EventSourceAuthStrategy]
_STATUS_OPTIONS = [s.value for s in EventSourceStatus]

_require_session_dep = Depends(require_ui_session)
_read_operator_dep = Depends(require_ui_read_operator)
_read_session_dep = Depends(get_session)
_raw_session_dep = Depends(get_raw_session)
_human_admin_dep = Depends(resolve_person_admin_or_403)


# --------------------------------------------------------------------------- helpers


def _set_csrf_cookie(response: HTMLResponse, token: str) -> None:
    response.set_cookie(
        key=CSRF_COOKIE_NAME,
        value=token,
        httponly=False,
        secure=True,
        samesite="strict",
        path="/ui",
    )


def _form_context(
    *,
    mode: str,
    csrf_token: str,
    values: dict[str, str],
    error: str | None = None,
    errors: dict[str, str] | None = None,
) -> dict[str, object]:
    return {
        "page_title": "Event Sources",
        "active_surface": "event-source",
        "mode": mode,
        "csrf_token": csrf_token,
        "values": values,
        "error": error,
        "errors": errors or {},
        "kind_options": _KIND_OPTIONS,
        "auth_options": _AUTH_OPTIONS,
        "status_options": _STATUS_OPTIONS,
    }


def _form_error(
    request: Request,
    *,
    mode: str,
    token: str,
    values: dict[str, str],
    error: str | None = None,
    errors: dict[str, str] | None = None,
) -> HTMLResponse:
    """Re-render the form with an inline error and refresh the CSRF cookie.

    *errors* maps a field name to its message. A name the form has a slot
    for (:data:`_FORM_FIELDS`) is shown beside that field; any other name
    would be shown nowhere, so its message goes into the banner instead.

    *error* is the page-level banner for a failure no single field owns
    (a Vault write, a 5xx, the name/slug 409). Leave it ``None`` on the
    validation path and the banner is built from *errors*: it says
    "correct the highlighted fields" only when a field is highlighted.
    """
    placed, unplaced = _split_field_errors(errors or {})
    if error is None:
        error = _validation_banner(placed, unplaced)
    response = get_templates().TemplateResponse(
        request,
        "event_source/form.html",
        _form_context(mode=mode, csrf_token=token, values=values, error=error, errors=placed),
    )
    _set_csrf_cookie(response, token)
    return response


def _parse_extras(raw: str) -> dict[str, object]:
    """Parse the extras textarea; empty is ``{}``. Raises ValueError on bad JSON."""
    raw = raw.strip()
    if not raw:
        return {}
    parsed = json.loads(raw)
    if not isinstance(parsed, dict):
        raise ValueError("extras must be a JSON object")
    return parsed


#: Fields whose 409 the API layer cannot tell apart. ``create_event_source``
#: raises one ``IntegrityError``-backed 409 covering the per-tenant ``name``
#: and the global ``slug`` unique constraints, so a conflict is attributed to
#: both rather than guessing which one collided.
_CONFLICT_FIELDS: Final[tuple[str, ...]] = ("name", "slug")

#: Banner shown alongside per-field messages so the page-level alert
#: still says *something* failed without repeating each field error.
_CORRECT_FIELDS_BANNER: Final[str] = (
    "Could not save the event source — please correct the highlighted fields."
)

#: The fields ``event_source/form.html`` has an ``error_for(...)`` slot for.
#: Must match those calls. An error keyed to any other name -- ``__root__``
#: from a model-level validator, say -- has no place beside a control, so
#: :func:`_form_error` shows it in the banner instead of dropping it.
_FORM_FIELDS: Final = frozenset(
    {"name", "slug", "kind", "auth_strategy", "status", "extras", "secret"}
)


def _split_field_errors(errors: dict[str, str]) -> tuple[dict[str, str], list[str]]:
    """Split *errors* into ``(placed, unplaced)``.

    *placed* keeps the entries the form can show beside a field; *unplaced*
    is the messages of every other entry, in order.
    """
    placed = {field: msg for field, msg in errors.items() if field in _FORM_FIELDS}
    unplaced = [msg for field, msg in errors.items() if field not in _FORM_FIELDS]
    return placed, unplaced


def _validation_banner(placed: dict[str, str], unplaced: list[str]) -> str:
    """The banner for a validation failure.

    Messages with no field are spelled out; "the highlighted fields" is
    mentioned only when at least one field is highlighted.
    """
    if not unplaced:
        return _CORRECT_FIELDS_BANNER
    banner = f"Could not save the event source: {'; '.join(unplaced)}"
    if placed:
        banner += " — also correct the highlighted fields."
    return banner


#: Form field name -> the enum that validates it. ``status`` is the form's
#: field name; the handler binds it as ``status_value`` to dodge the builtin.
_ENUM_FIELDS: Final[tuple[tuple[str, type[StrEnum]], ...]] = (
    ("kind", EventSourceKind),
    ("auth_strategy", EventSourceAuthStrategy),
    ("status", EventSourceStatus),
)


def _field_errors_from_validation(exc: ValidationError) -> dict[str, str]:
    """Map a Pydantic ``ValidationError`` onto ``{field: message}``.

    Each entry's ``loc`` names the field that rejected the value, which is
    exactly the attribution the form needs; flattening the exception to
    ``str(exc)`` throws it away. First error per field wins -- the form
    shows one message per control.
    """
    errors: dict[str, str] = {}
    for err in exc.errors():
        loc = err.get("loc") or ()
        field = str(loc[0]) if loc else "__root__"
        errors.setdefault(field, str(err.get("msg", "invalid value")))
    return errors


def _coerce_choices(
    *, kind: str, auth_strategy: str, status_value: str, extras: str
) -> tuple[dict[str, object], dict[str, str]]:
    """Coerce the closed-enum and JSON fields, attributing each failure.

    Returns ``(coerced, errors)``. Done ahead of the wire model because
    all four of these raise bare ``ValueError`` from inside the
    constructor call, where the field that caused it is no longer
    recoverable.
    """
    raw = {"kind": kind, "auth_strategy": auth_strategy, "status": status_value}
    coerced: dict[str, object] = {}
    errors: dict[str, str] = {}

    for field, enum_cls in _ENUM_FIELDS:
        try:
            coerced[field] = enum_cls(raw[field])
        except ValueError:
            allowed = ", ".join(m.value for m in enum_cls)
            errors[field] = f"{raw[field]!r} is not one of: {allowed}"

    try:
        coerced["extras"] = _parse_extras(extras)
    except ValueError as exc:
        errors["extras"] = f"not a JSON object — {exc}"

    return coerced, errors


def _detail(exc: HTTPException) -> str:
    """Flatten an HTTPException detail (str or structured dict) to one line."""
    if isinstance(exc.detail, str):
        return exc.detail
    if isinstance(exc.detail, dict):
        message = exc.detail.get("message") or exc.detail.get("error")
        if message:
            return str(message)
    return f"request failed ({exc.status_code})"


# --------------------------------------------------------------------------- handlers


async def _list(
    request: Request,
    operator: Operator = _read_operator_dep,
    session_ctx: UISessionContext = _require_session_dep,
    session: AsyncSession = _read_session_dep,
) -> HTMLResponse:
    probe = await resolve_role_probe(request, session_ctx)
    envelope = await list_event_sources(
        operator=operator, session=session, status_filter=None, limit=_LIST_LIMIT, cursor=None
    )
    # Mint the session-stable CSRF token so the inline delete forms submit.
    token = mint_csrf_token(str(session_ctx.session_id))
    context = {
        "page_title": "Event Sources",
        "active_surface": "event-source",
        "items": envelope.items,
        "is_tenant_admin": probe.is_tenant_admin,
        "csrf_token": token,
    }
    response = get_templates().TemplateResponse(request, "event_source/list.html", context)
    _set_csrf_cookie(response, token)
    return response


async def _new_form(
    request: Request,
    operator: Operator = _human_admin_dep,
    session_ctx: UISessionContext = _require_session_dep,
) -> HTMLResponse:
    del operator  # gate only
    token = mint_csrf_token(str(session_ctx.session_id))
    response = get_templates().TemplateResponse(
        request,
        "event_source/form.html",
        _form_context(mode="create", csrf_token=token, values={"status": "active"}),
    )
    _set_csrf_cookie(response, token)
    return response


async def _create(
    request: Request,
    operator: Operator = _human_admin_dep,
    name: str = Form(...),
    slug: str = Form(...),
    kind: str = Form(...),
    auth_strategy: str = Form(...),
    status_value: str = Form("active", alias="status"),
    extras: str = Form(""),
    secret: str = Form(""),
    session_ctx: UISessionContext = _require_session_dep,
    session: AsyncSession = _raw_session_dep,
) -> HTMLResponse | RedirectResponse:
    token = mint_csrf_token(str(session_ctx.session_id))
    submitted = {
        "name": name,
        "slug": slug,
        "kind": kind,
        "auth_strategy": auth_strategy,
        "status": status_value,
        "extras": extras,
    }
    coerced, field_errors = _coerce_choices(
        kind=kind, auth_strategy=auth_strategy, status_value=status_value, extras=extras
    )
    if not field_errors:
        try:
            body = EventSourceCreate(
                name=name,
                slug=slug,
                secret=SecretStr(secret) if secret else None,
                **coerced,  # type: ignore[arg-type]
            )
        except ValidationError as exc:
            field_errors = _field_errors_from_validation(exc)
    if field_errors:
        await session.rollback()
        return _form_error(
            request,
            mode="create",
            token=token,
            values=submitted,
            errors=field_errors,
        )
    try:
        await create_event_source(body=body, operator=operator, session=session)
        await session.commit()
    except HTTPException as exc:
        await session.rollback()
        detail = _detail(exc)
        # A 409 is the name/slug uniqueness pair; anything else (Vault
        # write, 5xx) belongs to no single field and stays banner-only.
        conflict = dict.fromkeys(_CONFLICT_FIELDS, detail) if exc.status_code == 409 else {}
        return _form_error(
            request,
            mode="create",
            token=token,
            values=submitted,
            error=detail,
            errors=conflict,
        )
    _log.info("ui_event_source_create", tenant_id=str(operator.tenant_id), slug=slug)
    return RedirectResponse("/ui/event-sources", status_code=303)


async def _edit_form(
    request: Request,
    slug: str,
    operator: Operator = _human_admin_dep,
    session_ctx: UISessionContext = _require_session_dep,
    session: AsyncSession = _read_session_dep,
) -> HTMLResponse:
    row = await resolve_event_source(session, operator.tenant_id, slug)
    token = mint_csrf_token(str(session_ctx.session_id))
    values = {
        "name": row.name,
        "slug": row.slug,
        "kind": row.kind,
        "auth_strategy": row.auth_strategy,
        "status": row.status,
        "extras": json.dumps(row.extras, indent=2) if row.extras else "",
        "has_secret": "yes" if row.secret_ref else "",
    }
    response = get_templates().TemplateResponse(
        request,
        "event_source/form.html",
        _form_context(mode="edit", csrf_token=token, values=values),
    )
    _set_csrf_cookie(response, token)
    return response


async def _edit(
    request: Request,
    slug: str,
    operator: Operator = _human_admin_dep,
    kind: str = Form(...),
    auth_strategy: str = Form(...),
    status_value: str = Form(..., alias="status"),
    extras: str = Form(""),
    secret: str = Form(""),
    session_ctx: UISessionContext = _require_session_dep,
    session: AsyncSession = _raw_session_dep,
) -> HTMLResponse | RedirectResponse:
    token = mint_csrf_token(str(session_ctx.session_id))
    submitted = {
        "slug": slug,
        "kind": kind,
        "auth_strategy": auth_strategy,
        "status": status_value,
        "extras": extras,
    }
    coerced, field_errors = _coerce_choices(
        kind=kind, auth_strategy=auth_strategy, status_value=status_value, extras=extras
    )
    if not field_errors:
        try:
            body = EventSourceUpdate(
                secret=SecretStr(secret) if secret else None,
                **coerced,  # type: ignore[arg-type]
            )
        except ValidationError as exc:
            field_errors = _field_errors_from_validation(exc)
    if field_errors:
        await session.rollback()
        return _form_error(
            request,
            mode="edit",
            token=token,
            values=submitted,
            errors=field_errors,
        )
    try:
        await update_event_source(slug=slug, body=body, operator=operator, session=session)
        await session.commit()
    except HTTPException as exc:
        await session.rollback()
        return _form_error(request, mode="edit", token=token, values=submitted, error=_detail(exc))
    _log.info("ui_event_source_update", tenant_id=str(operator.tenant_id), slug=slug)
    return RedirectResponse("/ui/event-sources", status_code=303)


async def _delete(
    request: Request,
    slug: str,
    operator: Operator = _human_admin_dep,
    session: AsyncSession = _raw_session_dep,
) -> RedirectResponse:
    try:
        await delete_event_source(slug=slug, operator=operator, session=session)
        await session.commit()
    except HTTPException as exc:
        await session.rollback()
        # A double-fire (already gone) is benign; land back on the list.
        # Any other refusal or failure is not hidden behind the redirect.
        if exc.status_code != status.HTTP_404_NOT_FOUND:
            raise
    _log.info("ui_event_source_delete", tenant_id=str(operator.tenant_id), slug=slug)
    return RedirectResponse("/ui/event-sources", status_code=303)


def build_event_source_router() -> APIRouter:
    """Construct the event-source admin UI router.

    Static-prefix routes (``/new``) register before the ``{slug}`` routes
    so a literal is never bound as a slug. ``response_model=None`` on the
    POST routes: they return ``HTMLResponse`` (inline error) |
    ``RedirectResponse`` (PRG success), a union FastAPI cannot model.
    """
    router = APIRouter(tags=["ui-event-source"])
    router.add_api_route("/ui/event-sources", _list, methods=["GET"], response_class=HTMLResponse)
    router.add_api_route(
        "/ui/event-sources/new", _new_form, methods=["GET"], response_class=HTMLResponse
    )
    router.add_api_route("/ui/event-sources", _create, methods=["POST"], response_model=None)
    router.add_api_route(
        "/ui/event-sources/{slug}/edit", _edit_form, methods=["GET"], response_class=HTMLResponse
    )
    router.add_api_route(
        "/ui/event-sources/{slug}/edit", _edit, methods=["POST"], response_model=None
    )
    router.add_api_route(
        "/ui/event-sources/{slug}/delete", _delete, methods=["POST"], response_model=None
    )
    return router
