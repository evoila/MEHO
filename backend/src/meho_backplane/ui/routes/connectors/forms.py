# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Target create / edit forms (DaisyUI modal, HTMX) for the connectors UI.

Initiative #340 (G10.3 Connectors + Targets UI), Task #874 (T2) work
items #3 / #4. T1 (#873) shipped the read surface (list + detail +
re-probe); this module layers the **write** surface on top:

* **``GET /ui/connectors/create``** -- HTMX-loaded create modal. The
  product ``<select>`` is server-rendered from
  :func:`~meho_backplane.connectors.registry.registered_product_tokens`
  -- the same set the ``POST /api/v1/targets`` handler validates
  ``product`` against, so a product an operator can pick is always a
  product the create call will accept (no dropdown / validator drift).
* **``POST /ui/connectors/create``** -- submit handler. Builds a
  :class:`~meho_backplane.targets.schemas.TargetCreate` from the form
  fields and delegates to the REST handler
  :func:`~meho_backplane.api.v1.targets.create_target` in-process so
  the UI and the REST surface share one validation + product-check +
  audit-binding code path (the same posture T1's re-probe handler uses
  by sharing ``resolve_connector_or_label`` with the REST probe route).
  Success -> 204 + ``HX-Redirect: /ui/connectors`` (re-renders the
  list with the new row); a Pydantic ``ValidationError`` (port out of
  1-65535, empty name, ...) re-renders the modal with per-field error
  messages and HTTP 422.
* **``GET /ui/connectors/{name}/edit``** -- HTMX-loaded edit modal,
  fields pre-populated server-side from the resolved target.
* **``PATCH /ui/connectors/{name}``** -- submit handler. Builds a
  :class:`~meho_backplane.targets.schemas.TargetUpdate` and delegates
  to :func:`~meho_backplane.api.v1.targets.update_target`.
* **``GET /ui/connectors/{name}/delete``** -- HTMX-loaded delete-confirm
  modal (G0.15-T10 #1218). Pre-checks the ``graph_node.target_id``
  cascade count so the modal surfaces the impact before the operator
  confirms. The same count drives the modal's submit URL to pre-set
  ``?force=true`` (mirroring the REST 409+``?force=true`` flow on
  :func:`~meho_backplane.api.v1.targets.delete_target`).
* **``POST /ui/connectors/{name}/delete``** -- submit handler. Calls
  :func:`~meho_backplane.api.v1.targets.delete_target` in-process so
  the UI delete and the REST delete share one cascade-count + soft-
  delete + audit code path. Success -> 204 + ``HX-Redirect: /ui/connectors``.

RBAC posture
------------

Create / edit are **tenant_admin only** and the gate is server-side:
every route here depends on
:func:`~meho_backplane.ui.routes.connectors.operator.resolve_operator_or_403`,
which lifts the full :class:`~meho_backplane.auth.operator.Operator`
from the BFF session, re-validates the access token through the
chassis JWT chain, and raises 403 for a non-admin caller. The
routers use its person-only form
:func:`~meho_backplane.ui.routes.connectors.operator.resolve_human_admin_or_403`,
so a console session of a machine login gets 403 too. The list /
detail templates additionally hide the create / edit affordances from
non-admins (UX), but a crafted POST / PATCH still hits the 403 -- the
template hiding is not the security boundary.

The lifted ``Operator`` is passed into the in-process REST handler so
the create / update logic runs under the caller's tenant scope; the
handler's own ``Depends(require_role(TENANT_ADMIN))`` is not re-run on
the in-process call, which is why the 403 gate lives on *this*
module's route deps.

CSRF posture
------------

``POST`` / ``PATCH`` under ``/ui/`` are gated by the chassis
:class:`~meho_backplane.ui.csrf.CSRFMiddleware` (signed double-submit)
before the handler runs. The modal form inherits the ``X-CSRF-Token``
header from the page-level ``hx-headers`` directive; each modal render
also re-mints + re-sets the ``meho_csrf`` cookie so a freshly-issued
token lines up with the cookie.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from urllib.parse import quote

import structlog
from fastapi import Request, status
from fastapi.responses import HTMLResponse
from pydantic import ValidationError
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from meho_backplane.api.v1.targets import (
    create_target,
    delete_target,
    update_target,
)
from meho_backplane.auth.operator import Operator
from meho_backplane.connectors.registry import registered_product_tokens
from meho_backplane.connectors.schemas import AuthModel
from meho_backplane.db.models import GraphNode
from meho_backplane.targets.high_risk import high_risk_view
from meho_backplane.targets.resolver import resolve_target
from meho_backplane.targets.schemas import TargetCreate, TargetUpdate
from meho_backplane.ui.auth.middleware import UISessionContext
from meho_backplane.ui.csrf import CSRF_COOKIE_NAME, mint_csrf_token
from meho_backplane.ui.routes.connectors.forms_declared import (
    DeclaredForm,
    check_declared,
    declared_view,
    load_declared,
)
from meho_backplane.ui.routes.connectors.forms_realm import (
    is_keycloak,
    realm_extras,
    realm_field_error,
    saved_with_warnings,
)
from meho_backplane.ui.templating import get_templates

__all__ = [
    "parse_aliases",
    "render_create_modal",
    "render_delete_modal",
    "render_edit_modal",
    "submit_create",
    "submit_delete",
    "submit_edit",
]

_log = structlog.get_logger(__name__)


def _set_csrf_cookie(response: HTMLResponse, csrf_token: str) -> None:
    """Mirror the chassis CSRF cookie posture for the modal renders.

    Same attributes T1's list / detail / probe renders set so the
    freshly-minted double-submit token lines up with the cookie the
    browser sends back on the form submit.
    """
    response.set_cookie(
        key=CSRF_COOKIE_NAME,
        value=csrf_token,
        httponly=False,
        secure=True,
        samesite="strict",
        path="/ui",
    )


def _product_options() -> list[str]:
    """Return the sorted product tokens the create dropdown offers.

    Sourced from
    :func:`~meho_backplane.connectors.registry.registered_product_tokens`
    -- the canonical set ``POST /api/v1/targets`` validates ``product``
    against. ``GET /api/v1/connectors`` surfaces the operator's
    *ingested* connectors, but the create-time validator keys on the
    registered-connector products; sourcing the dropdown from the same
    set the validator uses means a selectable product is always an
    acceptable product (the alternative -- driving the dropdown from
    the ingest list -- would let an operator pick a product the POST
    then rejects with a 422). Sorted for a stable render order.
    """
    return sorted(registered_product_tokens())


def parse_aliases(raw: str | None) -> list[str]:
    """Split the comma-separated ``aliases`` form field into a list.

    Empty / whitespace entries are dropped and duplicates de-duplicated
    while preserving first-seen order. Returns ``[]`` (never ``None``)
    when *raw* is missing so the :class:`TargetCreate` /
    :class:`TargetUpdate` builders never need a separate ``None``
    branch. Mirrors the comma-list shape the memory create modal uses
    for tags (:func:`~meho_backplane.ui.routes.memory._modal_shared.parse_tags`).
    """
    if not raw or not raw.strip():
        return []
    seen: set[str] = set()
    result: list[str] = []
    for part in raw.split(","):
        cleaned = part.strip()
        if not cleaned or cleaned in seen:
            continue
        seen.add(cleaned)
        result.append(cleaned)
    return result


def _validation_errors_by_field(exc: ValidationError) -> dict[str, str]:
    """Project a Pydantic :class:`ValidationError` into a field->message map.

    Keys are the first ``loc`` element (the field name); the value is
    the human-readable ``msg`` Pydantic produced (e.g. "Input should be
    less than or equal to 65535" for a port out of range, "String
    should have at least 1 character" for an empty name). The template
    renders the message under the matching field. A field with multiple
    errors keeps the first -- the form surfaces one message per field,
    which is the convention DaisyUI's ``input-error`` + label pattern
    expects.
    """
    errors: dict[str, str] = {}
    for err in exc.errors():
        loc = err.get("loc") or ()
        field = str(loc[0]) if loc else "__root__"
        errors.setdefault(field, str(err.get("msg", "invalid value")))
    return errors


async def render_create_modal(
    request: Request,
    session_ctx: UISessionContext,
) -> HTMLResponse:
    """Render the HTMX-loaded create modal fragment.

    Called by ``GET /ui/connectors/create`` (tenant_admin-gated on the
    route dep). The product dropdown is server-rendered from the
    registered-connector product set; the auth_model dropdown from the
    :class:`~meho_backplane.connectors.schemas.AuthModel` enum.
    """
    csrf_token = mint_csrf_token(str(session_ctx.session_id))
    response = get_templates().TemplateResponse(
        request,
        "connectors/_create_modal.html",
        _build_form_context(csrf_token, mode="create"),
    )
    _set_csrf_cookie(response, csrf_token)
    return response


async def render_edit_modal(
    request: Request,
    session_ctx: UISessionContext,
    operator: Operator,
    db_session: AsyncSession,
    *,
    target_name: str,
) -> HTMLResponse:
    """Render the edit modal pre-populated from the resolved target.

    Called by ``GET /ui/connectors/{name}/edit`` (tenant_admin-gated).
    Resolves the target tenant-scoped via
    :func:`~meho_backplane.targets.resolver.resolve_target` (404 on a
    cross-tenant or unknown name, so an admin in tenant B can never
    load tenant A's edit form). ``name`` and ``product`` render as
    read-only context for the operator (``name`` is immutable per the
    G0.3 contract; ``product`` is patchable but edited through the same
    dropdown the create form uses).
    """
    target = await resolve_target(db_session, session_ctx.tenant_id, target_name)
    csrf_token = mint_csrf_token(str(session_ctx.session_id))
    context = _build_form_context(csrf_token, mode="edit")
    # The "high risk" part of the window shows the mark as every read shows it.
    high_risk, high_risk_source = high_risk_view(target)
    context["target"] = {
        "name": target.name,
        # The two "high risk" forms send it: the click is for this target only.
        "id": str(target.id),
        "high_risk": high_risk,
        "high_risk_source": high_risk_source,
        # The aliases input is a comma-separated free-text field (parsed
        # back to a list by ``parse_aliases`` on submit), so pre-populate
        # it as the joined string rather than the list repr.
        "aliases": ", ".join(target.aliases),
        "product": target.product,
        "host": target.host,
        # ``port`` is rendered into a numeric ``value=""`` attribute;
        # ``None`` must render as empty (not the literal "None"), so the
        # ``field_value`` macro's ``not in (None, "")`` guard already
        # drops it -- but stringify a present port so the macro's
        # value-echo path renders the digits.
        "port": str(target.port) if target.port is not None else None,
        "fqdn": target.fqdn,
        "secret_ref": target.secret_ref,
        "auth_model": target.auth_model,
        "vpn_required": target.vpn_required,
        "notes": target.notes,
        "managed_realm": (target.extras or {}).get("managed_realm"),
    }
    declared = await load_declared(operator, target.product, target.preferred_impl_id)
    if declared is not None:
        context["declared"] = declared_view(declared, values={}, stored=target.extras)
    response = get_templates().TemplateResponse(
        request,
        "connectors/_edit_modal.html",
        context,
    )
    _set_csrf_cookie(response, csrf_token)
    return response


def _build_form_context(csrf_token: str, *, mode: str) -> dict[str, object]:
    """Build the template context shared by the create + edit modals."""
    return {
        "page_title": "Targets",
        "active_surface": "connectors",
        "csrf_token": csrf_token,
        "mode": mode,
        "product_options": _product_options(),
        "auth_models": [m.value for m in AuthModel],
        # Bare-form re-render carries no errors / submitted values.
        "errors": {},
        "values": {},
        "declared": None,
    }


def _redirect_to_list() -> HTMLResponse:
    """Return a 204 + ``HX-Redirect`` so HTMX reloads the targets list.

    The canonical HTMX post-mutation navigation pattern
    (https://htmx.org/headers/hx-redirect/). The list re-renders with
    the freshly created / edited row -- satisfying the #874 acceptance
    criterion "success -> updated list". Mirrors the memory create
    handler's success shape.
    """
    return HTMLResponse(
        status_code=status.HTTP_204_NO_CONTENT,
        headers={"HX-Redirect": "/ui/connectors"},
    )


def target_page_path(name: str) -> str:
    """The web address of one target's own page; the name is one path segment."""
    return f"/ui/connectors/{quote(name, safe='')}"


def _redirect_to_target(path: str) -> HTMLResponse:
    """Return a 204 + ``HX-Redirect`` so HTMX opens the new target's own page.

    A new target opens on its page, where the credential card is, instead of
    the list. Only the create form uses it; edit still returns to the list.
    """
    return HTMLResponse(
        status_code=status.HTTP_204_NO_CONTENT,
        headers={"HX-Redirect": path},
    )


def _after_create(request: Request, name: str, warnings: Sequence[str]) -> HTMLResponse:
    """Open the new target's page, or show the saved-with-warning modal that leads there."""
    page = target_page_path(name)
    modal = saved_with_warnings(
        request, name, warnings, continue_href=page, continue_label="Open target"
    )
    return modal or _redirect_to_target(page)


async def submit_create(
    request: Request,
    session_ctx: UISessionContext,
    operator: Operator,
    db_session: AsyncSession,
    *,
    name: str,
    product: str,
    host: str,
    port: str | None,
    auth_model: str,
    secret_ref: str | None,
    vpn_required: bool,
    aliases_raw: str | None,
    notes: str | None,
    managed_realm: str | None = None,
    preferred_impl_id: str | None = None,
    extra_values: Mapping[str, str] | None = None,
) -> HTMLResponse:
    """Build a :class:`TargetCreate` and delegate to the REST create handler.

    Form fields arrive as strings (``port`` is a free-text input so an
    empty submit is ``None`` rather than 0); we hand the raw shapes to
    :class:`TargetCreate` so Pydantic runs the *same* coercion +
    validation the REST POST body runs (port 1-65535, name min_length=1,
    auth_model enum membership). A :class:`ValidationError` re-renders
    the modal with per-field messages + HTTP 422; a valid model is
    passed straight to :func:`~meho_backplane.api.v1.targets.create_target`
    so the product-registry check, the duplicate-name 409, the audit
    binding, and the broadcast hook all fire exactly as they do on the
    REST surface. A Keycloak target also needs ``extras["managed_realm"]``.
    """
    raw_values = {
        "name": name,
        "product": product,
        "host": host,
        "port": port or "",
        "auth_model": auth_model,
        "secret_ref": secret_ref or "",
        "vpn_required": vpn_required,
        "aliases": aliases_raw or "",
        "notes": notes or "",
        "managed_realm": managed_realm or "",
        "preferred_impl_id": preferred_impl_id or "",
        **(extra_values or {}),
    }
    declared, extras, impl_id, errors = await _read_declared(
        operator, product, managed_realm, preferred_impl_id, extra_values
    )
    if errors:
        return _render_form_with_errors(
            request,
            csrf_session_id=str(session_ctx.session_id),
            mode="create",
            values=raw_values,
            errors=errors,
            declared=declared,
        )
    try:
        body = _create_body(
            name=name,
            product=product,
            host=host,
            port=port,
            auth_model=auth_model,
            vpn_required=vpn_required,
            aliases_raw=aliases_raw,
            notes=notes,
            secret_ref=secret_ref,
            extras=extras,
            impl_id=impl_id,
            managed_realm=managed_realm,
        )
    except (ValidationError, ValueError) as exc:
        return _render_form_with_errors(
            request,
            csrf_session_id=str(session_ctx.session_id),
            mode="create",
            exc=exc,
            values=raw_values,
            declared=declared,
        )

    created = await create_target(body=body, operator=operator, session=db_session)
    _log.info(
        "ui_target_create",
        tenant_id=str(session_ctx.tenant_id),
        operator_sub=session_ctx.operator_sub,
        name=body.name,
    )
    return _after_create(request, body.name, created.warnings)


async def submit_edit(
    request: Request,
    session_ctx: UISessionContext,
    operator: Operator,
    db_session: AsyncSession,
    *,
    target_name: str,
    product: str,
    host: str,
    port: str | None,
    auth_model: str,
    secret_ref: str | None,
    vpn_required: bool,
    aliases_raw: str | None,
    notes: str | None,
    managed_realm: str | None = None,
    preferred_impl_id: str | None = None,
    extra_values: Mapping[str, str] | None = None,
) -> HTMLResponse:
    """Build a :class:`TargetUpdate` and delegate to the REST update handler.

    The edit form posts every field every time (it's pre-populated, so
    the operator's view of "the target" is the full set), so the PATCH
    body carries the full editable surface rather than a sparse diff.
    ``name`` is not patchable (G0.3 contract: rename = delete + create)
    so it only addresses the row -- it is never in the
    :class:`TargetUpdate` body. A :class:`ValidationError` re-renders
    the edit modal with per-field messages; a valid model goes to
    :func:`~meho_backplane.api.v1.targets.update_target`, which runs the
    product-registry validation and the 404-on-cross-tenant resolve.
    For a Keycloak target the ``managed_realm`` field is set in the
    target's extras; every other extras key stays as it is.
    """
    raw_values = {
        "name": target_name,
        "product": product,
        "host": host,
        "port": port or "",
        "auth_model": auth_model,
        "secret_ref": secret_ref or "",
        "vpn_required": vpn_required,
        "aliases": aliases_raw or "",
        "notes": notes or "",
        "managed_realm": managed_realm or "",
        "preferred_impl_id": preferred_impl_id or "",
        **(extra_values or {}),
    }
    declared, extras, impl_id, errors = await _read_declared(
        operator, product, managed_realm, preferred_impl_id, extra_values
    )
    if errors:
        return _render_form_with_errors(
            request,
            csrf_session_id=str(session_ctx.session_id),
            mode="edit",
            values=raw_values,
            errors=errors,
            declared=declared,
        )
    try:
        merged = await _merged_extras(
            db_session, session_ctx, target_name, product, managed_realm, declared, extras
        )
        body = _update_body(
            merged,
            impl_id,
            product=product,
            host=host,
            port=port,
            auth_model=auth_model,
            secret_ref=secret_ref,
            vpn_required=vpn_required,
            aliases_raw=aliases_raw,
            notes=notes,
        )
    except (ValidationError, ValueError) as exc:
        return _render_form_with_errors(
            request,
            csrf_session_id=str(session_ctx.session_id),
            mode="edit",
            exc=exc,
            values=raw_values,
            declared=declared,
        )

    updated = await update_target(
        name=target_name,
        body=body,
        operator=operator,
        session=db_session,
    )
    _log.info(
        "ui_target_edit",
        tenant_id=str(session_ctx.tenant_id),
        operator_sub=session_ctx.operator_sub,
        name=target_name,
    )
    return saved_with_warnings(request, target_name, updated.warnings) or _redirect_to_list()


async def _read_declared(
    operator: Operator,
    product: str,
    managed_realm: str | None,
    preferred_impl_id: str | None,
    extra_values: Mapping[str, str] | None,
) -> tuple[DeclaredForm | None, dict[str, object], str | None, dict[str, str]]:
    """The declarations, the extras, the chosen class and the field errors of a submit."""
    declared = await load_declared(operator, product, preferred_impl_id)
    extras: dict[str, object] = {}
    impl_id: str | None = None
    errors = dict(realm_field_error(product, managed_realm) or {})
    if declared is not None:
        extras, impl_id, extra_errors = check_declared(
            declared, extra_values or {}, preferred_impl_id
        )
        errors.update(extra_errors)
    return declared, extras, impl_id, errors


async def _merged_extras(
    db_session: AsyncSession,
    session_ctx: UISessionContext,
    target_name: str,
    product: str,
    managed_realm: str | None,
    declared: DeclaredForm | None,
    extras: Mapping[str, object],
) -> dict[str, object] | None:
    """The stored extras with the submitted declared values and realm put in.

    ``None`` when the form has nothing to change in the extras. Keys the
    connector does not declare stay as they are.
    """
    keycloak_realm = is_keycloak(product) and bool(managed_realm)
    fields = declared.fields if declared is not None else ()
    if not keycloak_realm and not fields:
        return None
    target = await resolve_target(db_session, session_ctx.tenant_id, target_name)
    merged = dict(target.extras or {})
    for field in fields:
        merged.pop(field.key, None)
    merged.update(extras)
    return realm_extras(merged, str(managed_realm)) if keycloak_realm else merged


def _create_body(
    *,
    name: str,
    product: str,
    host: str,
    port: str | None,
    auth_model: str,
    vpn_required: bool,
    aliases_raw: str | None,
    notes: str | None,
    secret_ref: str | None,
    extras: Mapping[str, object],
    impl_id: str | None,
    managed_realm: str | None,
) -> TargetCreate:
    """Build the :class:`TargetCreate` of a create form (may raise a validation error)."""
    # #2872: pass ``secret_ref`` only when the operator actually typed one.
    # A blank field must stay *omitted* so ``create_target`` derives the
    # #1723 per-tenant default; passing ``secret_ref=None`` explicitly would
    # now land in ``model_fields_set`` and register as a deliberate "no
    # credential" (persisted NULL), which is not what a blank create form
    # means. (``submit_edit`` keeps ``secret_ref or None`` on purpose:
    # blanking a populated field there *is* an intentional clear.)
    # Building the input as a dict + ``model_validate`` (mirroring the import
    # path's ``_build_create_body``) keeps ``model_fields_set`` key-accurate:
    # ``secret_ref`` is present only when the operator typed one.
    create_data: dict[str, object] = {
        "name": name,
        "product": product,
        "host": host,
        "port": _coerce_port(port),
        "auth_model": AuthModel(auth_model),
        "vpn_required": vpn_required,
        "aliases": parse_aliases(aliases_raw),
        "notes": notes or None,
    }
    if secret_ref and secret_ref.strip():
        create_data["secret_ref"] = secret_ref
    all_extras = (
        realm_extras(extras, managed_realm) if is_keycloak(product) and managed_realm else extras
    )
    if all_extras:
        create_data["extras"] = dict(all_extras)
    if impl_id:
        create_data["preferred_impl_id"] = impl_id
    return TargetCreate.model_validate(create_data)


def _update_body(
    merged_extras: dict[str, object] | None,
    impl_id: str | None,
    *,
    product: str,
    host: str,
    port: str | None,
    auth_model: str,
    secret_ref: str | None,
    vpn_required: bool,
    aliases_raw: str | None,
    notes: str | None,
) -> TargetUpdate:
    """Build the :class:`TargetUpdate` of an edit form (may raise a validation error)."""
    update_data: dict[str, object] = {}
    if merged_extras is not None:
        update_data["extras"] = merged_extras
    if impl_id:
        update_data["preferred_impl_id"] = impl_id
    update_data.update(
        product=product,
        host=host,
        port=_coerce_port(port),
        auth_model=AuthModel(auth_model),
        secret_ref=secret_ref or None,
        vpn_required=vpn_required,
        aliases=parse_aliases(aliases_raw),
        notes=notes or None,
    )
    return TargetUpdate.model_validate(update_data)


def _coerce_port(raw: str | None) -> int | None:
    """Coerce the free-text ``port`` field to ``int | None``.

    An empty / whitespace input is ``None`` (port is optional). A
    non-empty value is parsed to ``int``; a non-numeric value raises
    :class:`ValueError`, which the submit handlers catch alongside
    :class:`ValidationError` so a typo'd port ("80a") surfaces as a
    field error rather than a 500. The 1-65535 range check is left to
    :class:`TargetCreate` / :class:`TargetUpdate` so the bound lives in
    one place (the schema) rather than being duplicated here.
    """
    if raw is None or not raw.strip():
        return None
    return int(raw.strip())


async def render_delete_modal(
    request: Request,
    session_ctx: UISessionContext,
    db_session: AsyncSession,
    *,
    target_name: str,
) -> HTMLResponse:
    """Render the delete-confirm modal pre-checked against the cascade count.

    G0.15-T10 #1218. Called by ``GET /ui/connectors/{name}/delete``
    (tenant_admin-gated server-side). Resolves the target tenant-scoped
    via :func:`~meho_backplane.targets.resolver.resolve_target` (404 on
    cross-tenant / unknown -- the same gate the REST delete handler
    enforces) and counts ``graph_node.target_id`` references so the
    modal surfaces the cascade impact before the operator confirms.

    The count is a UX hint: the REST handler at
    :func:`~meho_backplane.api.v1.targets.delete_target` is the
    authority -- it re-counts on POST and 409s if non-zero without
    ``?force=true``. Surfacing the count here lets the modal pre-set
    the submit's ``force=true`` flag (mirroring the REST contract) so
    a tenant_admin who has read the cascade warning gets a single-
    click confirm path rather than a 409 + re-submit dance.
    """
    target = await resolve_target(db_session, session_ctx.tenant_id, target_name)
    count_stmt = select(func.count()).select_from(GraphNode).where(GraphNode.target_id == target.id)
    graph_node_refs = int((await db_session.execute(count_stmt)).scalar_one())
    csrf_token = mint_csrf_token(str(session_ctx.session_id))
    context: dict[str, object] = {
        "page_title": "Targets",
        "active_surface": "connectors",
        "csrf_token": csrf_token,
        "target": {"name": target.name},
        "graph_node_refs": graph_node_refs,
    }
    response = get_templates().TemplateResponse(
        request,
        "connectors/_delete_modal.html",
        context,
    )
    _set_csrf_cookie(response, csrf_token)
    return response


async def submit_delete(
    session_ctx: UISessionContext,
    operator: Operator,
    db_session: AsyncSession,
    *,
    target_name: str,
    force: bool,
) -> HTMLResponse:
    """Delegate to :func:`~meho_backplane.api.v1.targets.delete_target`.

    G0.15-T10 #1218. The REST handler:

    * resolves the target tenant-scoped (404 on cross-tenant);
    * counts ``graph_node`` references and 409s when non-zero without
      ``force=true`` (the modal pre-sets force when the pre-check shows
      a non-zero count, so the typical UI submit lands a clean 204);
    * stamps ``deleted_at`` and writes the audit row
      (``audit_op_id='targets.delete'``).

    Returns the same 204 + ``HX-Redirect: /ui/connectors`` shape the
    create / edit submit handlers return so HTMX takes the operator
    back to the list with the deleted row gone.
    """
    await delete_target(
        name=target_name,
        force=force,
        operator=operator,
        session=db_session,
    )
    _log.info(
        "ui_target_delete",
        tenant_id=str(session_ctx.tenant_id),
        operator_sub=session_ctx.operator_sub,
        name=target_name,
        force=force,
    )
    return _redirect_to_list()


def _render_form_with_errors(
    request: Request,
    *,
    csrf_session_id: str,
    mode: str,
    values: dict[str, object],
    exc: ValidationError | ValueError | None = None,
    errors: dict[str, str] | None = None,
    declared: DeclaredForm | None = None,
) -> HTMLResponse:
    """Re-render the modal form fragment carrying per-field errors + 422.

    The HTMX form targets itself with ``hx-swap="outerHTML"`` so the
    422 response body (the re-rendered form) replaces the form in
    place; the operator keeps their typed values (echoed back via
    ``values``) and sees the field-level messages. 422 is the
    spec-correct status for "the submitted form failed validation" and
    matches the status the REST ``POST /api/v1/targets`` returns for the
    same Pydantic failure.
    """
    if errors is None and isinstance(exc, ValidationError):
        errors = _validation_errors_by_field(exc)
    elif errors is None:
        # A bare ValueError comes only from the port coercion; attribute
        # it to the port field so the message lands under the right input.
        errors = {"port": "port must be a whole number between 1 and 65535"}
    csrf_token = mint_csrf_token(csrf_session_id)
    context = _build_form_context(csrf_token, mode=mode)
    context["errors"] = errors
    context["values"] = values
    if declared is not None:
        context["declared"] = declared_view(declared, values=values, errors=errors)
    if mode == "edit":
        # The edit modal reads ``target.name`` for the form action URL;
        # echo it back from the submitted values so the re-render posts
        # to the same target.
        context["target"] = {"name": values.get("name", "")}
    template = (
        "connectors/_create_modal.html" if mode == "create" else "connectors/_edit_modal.html"
    )
    response = get_templates().TemplateResponse(
        request,
        template,
        context,
        status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
    )
    _set_csrf_cookie(response, csrf_token)
    return response
