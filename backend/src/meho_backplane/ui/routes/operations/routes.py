# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group
# code-quality-allow: file-size -- a single-surface UI router carrying T1
# (launcher/search/drawer) + T2 (preview) + T3 (run/call) of the operations
# console. Each route is a thin BFF handler delegating to a ``_render_*``
# helper; the length is the count of console surfaces this one file owns, not
# per-function complexity. Mirrors the kb router's same file-size escape
# valve. A split into per-task modules is a sibling-surface refactor out of
# scope for this task.

"""Operations launcher UI routes: connector picker + group browse + search + drawer + run.

Initiative #1835 (G10.9 Operations console), Tasks #1879 (T1 launcher),
#1880 (T2 preview), #1881 (T3 run). The execution entry surface for the
console. Today the only way to find AND run an operation from the web is
the CLI (``meho operation groups`` / ``meho operation search`` /
``meho <connector> <op>``); this package adds the cross-connector web
launcher, the read-only request preview, and the confirm-gated run.

Why a session BFF and not the Bearer ``/api/v1/operations/*`` routes
-------------------------------------------------------------------

The REST operation routes (``api/v1/operations.py``) are Bearer-gated over
a verified JWT. A browser carrying only the BFF session cookie cannot
authenticate them. So this module adds ``/ui/operations`` sub-routes that
are ``require_ui_operator``-gated and call the operation meta-tools
(:func:`~meho_backplane.operations.meta_tools.list_operation_groups` /
:func:`~meho_backplane.operations.meta_tools.search_operations` /
:func:`~meho_backplane.operations.meta_tools.describe_descriptor`) and the
connector listing
(:func:`~meho_backplane.operations.ingest.list_connectors.list_ingested_connectors`)
in-process -- the same console-surface pattern the approvals / corpus / kb
surfaces use. All three meta-tools are complete and tested (Goal #388); no
backend work happens here.

Route inventory
---------------

* ``GET /ui/operations`` -- the full-page launcher (``extends base.html``).
  Renders the connector picker (populated from the connector listing so the
  operator never types a ``connector_id`` by hand), and -- when a
  ``connector_id`` is selected -- the group list + search results region.
  Content-negotiated on ``HX-Request``: a picker change re-fetches THIS
  route with ``HX-Request: true`` and gets only the ``_results.html``
  fragment.
* ``GET /ui/operations/search`` -- the HTMX search/browse partial. Takes
  ``connector_id`` + ``q`` (the canonical free-text param; NOT ``query``).
  Empty ``q`` browses the connector's operation groups; non-empty ``q``
  runs the hybrid BM25 + cosine search. Debounced via
  ``hx-trigger="keyup changed delay:300ms"`` + ``hx-push-url`` so searches
  are shareable.
* ``GET /ui/operations/descriptor/{descriptor_id}`` -- the operation
  detail drawer fragment (read). See the RBAC note below. The drawer
  render mints + re-sets the ``meho_csrf`` cookie so the preview form it
  carries (below) has a matching double-submit pair after the swap.
* ``POST /ui/operations/preview`` (Task #1880, T2) -- the read-only
  request **preview** action that lives inside the detail drawer: given
  the chosen op + a target + params, it renders the literal would-be HTTP
  request (``method`` / ``resolved_path`` / ``query`` / ``redacted_body``)
  **without dispatching it**. CSRF-gated (it is a ``POST`` under ``/ui/``)
  and ``require_ui_operator``-gated; calls
  :func:`~meho_backplane.operations.meta_tools.preview_operation`
  in-process -- the same in-process BFF pattern the approvals decision
  POSTs use, because the Bearer-gated ``POST /api/v1/operations/preview``
  cannot be authenticated by a session cookie. Preview NEVER sends a
  request and writes NO audit row; dispatch (Run) is T3.

* ``GET /ui/operations/run/{descriptor_id}`` (Task #1881, T3) -- the
  run-confirm modal fragment. Renders the target field, the params editor,
  an optional ``work_ref`` field, an UNMISSABLE ``safety_level`` /
  ``requires_approval`` banner, and a confirm button. The literal ``run``
  segment registers under its own prefix; the only ``{param}`` route below
  it is ``descriptor/{id}`` (a distinct prefix), so first-match-wins never
  mis-binds. The modal render mints + re-sets the ``meho_csrf`` cookie so
  the confirm button's OWN ``hx-headers`` echo lines up after the swap
  rotates it.
* ``POST /ui/operations/call`` (Task #1881, T3) -- the **dispatch** action,
  the highest-blast-radius surface the console gains: it executes a real
  connector op against a live target. CSRF-gated (a ``POST`` under ``/ui/``)
  and ``require_ui_call_role``-gated; calls
  :func:`~meho_backplane.operations.meta_tools.call_operation` IN-PROCESS --
  the same BFF pattern the approvals decision POSTs use, because the
  Bearer-gated ``POST /api/v1/operations/call`` cannot be authenticated by a
  session cookie. Renders the ``OperationResult`` envelope inline
  (``operations/_result.html``): ``status="ok"`` shows the result (or, when
  the payload spilled out-of-band, the :class:`ResultHandle` metadata rather
  than a huge blob); ``status="error"`` / ``"denied"`` shows the error +
  ``extras.error_code``; ``status="awaiting_approval"`` shows the pending-row
  banner with a deep-link to ``/ui/approvals`` carrying
  ``extras["approval_request_id"]`` -- so the operator is never shown a
  silent / empty success when the policy gate parked the op.

awaiting_approval (load-bearing -- the silent-success trap)
-----------------------------------------------------------

``call_operation`` ALWAYS returns a structured
:class:`~meho_backplane.connectors.schemas.OperationResult` envelope;
errors land inside it (``status="error"``), not as HTTP 4xx. A
``requires_approval`` op routed through the policy gate returns
``status="awaiting_approval"`` with ``extras["approval_request_id"]`` (the
durable pending-row UUID, ``operations/_errors.py`` ``result_awaiting_approval``).
Since G11.7-T1 (#1401) a human OPERATOR running a ``requires_approval`` op
is routed to the approval queue (not hard-denied), so this status is the
common case for the console's governed writes. The result fragment surfaces
it as a banner + a deep-link into ``/ui/approvals/{approval_request_id}``
(the surface #1778 shipped) -- otherwise the operator thinks the op
silently did nothing.

The literal ``search`` / ``descriptor`` / ``preview`` / ``run`` / ``call``
segments register BEFORE the ``{descriptor_id}`` route is even relevant --
the only ``{param}`` route sits under the distinct
``/ui/operations/descriptor/`` (and ``/ui/operations/run/``) prefixes, so
first-match-wins routing never binds ``search`` / ``preview`` / ``call`` as
a descriptor id (and ``preview`` / ``call`` are POST routes, so they could
not collide with the GET slug route regardless). The router is registered
ahead of the stubs aggregate in
:func:`meho_backplane.ui.routes.build_router`.

Preview envelope + the one hard 400
-----------------------------------

:func:`preview_operation` returns the structured envelope verbatim:
``status`` of ``"ok"`` (carries ``method`` / ``resolved_path`` / ``query``
/ ``redacted_body``) / ``"error"`` / ``"unavailable"`` (the operator-input
faults -- unknown op, invalid params, unresolvable connector -- come back
INSIDE the envelope with ``extras.error_code``, NOT as HTTP 4xx, the same
contract as ``POST /api/v1/operations/preview``). The one exception that
surfaces as a hard ``400`` is a missing target name (a ``ValueError`` from
the meta-tool's target normalisation); the BFF route replicates the REST
route's ``try/except ValueError`` and renders that ``400`` as an inline
form error rather than tearing the operator out of the drawer.

The ``redacted_body`` is the would-be body run through the SAME
connector-boundary redaction pipeline the response path uses -- it is not
a new raw-secret surface, so it is surfaced verbatim (with a clear
"redacted -- secrets masked" note) and never un-redacted.

connector_id shape (load-bearing)
---------------------------------

The picker emits the ``<impl_id>-<version>`` id (e.g. ``k8s-1.x``,
``vault-1.x``) the meta-tools expect, NOT the bare product slug
(``vault``), which names no connector and raises
:class:`~meho_backplane.operations.meta_tools.UnknownConnectorError`. The
picker is populated from
:func:`~meho_backplane.operations.ingest.list_connectors.list_ingested_connectors`,
whose ``connector_id`` round-trips through the dispatcher resolve path by
construction (#773), so an operator selecting a listed connector never hits
a 404. A ``connector_id`` that is registered-but-not-ingested raises
:class:`~meho_backplane.operations.meta_tools.ConnectorNotIngestedError`;
the search partial renders its typed ``next_step`` ingest hint rather than
an empty result.

RBAC (load-bearing -- the same-template-both-roles trap)
--------------------------------------------------------

* OPERATOR: group browse + hybrid search + the drawer's operator-safe
  fields (``op_id`` / ``summary`` / ``description`` / ``method`` / ``path``
  / ``safety_level`` / ``requires_approval`` / ``parameter_schema``).
* TENANT_ADMIN: additionally the ``llm_instructions`` block in the drawer.

``llm_instructions`` is the per-op agent prompt; leaking it to a read-only
operator is a prompt-injection vector (``api/v1/operations.py:22-25``). The
drawer must NOT render it for a plain operator. This module uses
:func:`~meho_backplane.ui.routes.connectors.operator.resolve_role_probe`
(fails SOFT to no-privileges) to drive the template's ``is_tenant_admin``
conditional, and only threads ``llm_instructions`` into the template
context when the probe says tenant_admin -- so a non-admin render never
carries the prompt text in its body, even though
:func:`~meho_backplane.operations.meta_tools.describe_descriptor` returns
it unconditionally on the model.

Tenant isolation
----------------

Every read derives ``tenant_id`` from the validated
:class:`UISessionContext` only (via the lifted :class:`Operator`); the
meta-tools' tenant-scoped queries make a cross-tenant descriptor id
indistinguishable from a missing one (404).
"""

from __future__ import annotations

import json
import uuid
from dataclasses import dataclass
from functools import partial
from typing import Any, Final
from urllib.parse import urlencode

import structlog
from fastapi import APIRouter, Depends, Form, HTTPException, Query, Request, status
from fastapi.responses import HTMLResponse
from sqlalchemy import select

from meho_backplane.auth.operator import Operator
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import EndpointDescriptor, OperationRun, OperationRunOrigin
from meho_backplane.no_store import answer_scope, set_no_store
from meho_backplane.operations._lookup import enabled_for_tenant_clause, parse_connector_id
from meho_backplane.operations._secret_values import asks_reveal
from meho_backplane.operations.ingest.list_connectors import list_ingested_connectors
from meho_backplane.operations.meta_tools import (
    ConnectorNotIngestedError,
    UnknownConnectorError,
    call_operation,
    describe_descriptor,
    list_operation_groups,
    preview_operation,
    search_operations,
)
from meho_backplane.operations.operation_run import OperationRunNotFoundError
from meho_backplane.operations.operation_run_service import (
    get_operation_run_service,
    run_result_visible_to,
)
from meho_backplane.settings import get_settings
from meho_backplane.ui.auth.middleware import (
    UISessionContext,
    require_ui_any_role,
    require_ui_call_role,
    require_ui_operator,
)
from meho_backplane.ui.auth.refresh import (
    load_fresh_session,
    verify_access_token_with_refresh,
)
from meho_backplane.ui.csrf import mint_csrf_token
from meho_backplane.ui.routes.approvals.render import parked_request_chain, set_csrf_cookie
from meho_backplane.ui.routes.connectors.operator import (
    OperatorRoleProbe,
    resolve_role_probe,
)
from meho_backplane.ui.routes.operations.run_view import (
    ANSWER_WAIT_SECONDS,
    POLL_SECONDS,
    run_view,
)
from meho_backplane.ui.routes.secret_values.audit import (
    FAILED,
    REQUEST_REFUSED,
    SIGN_IN_TOO_OLD,
    DirectTry,
    unmarked_run_reason,
    write_secret_value_row,
)
from meho_backplane.ui.routes.secret_values.sign_in import (
    has_fresh_secret_sign_in,
    secret_sign_in_link,
)
from meho_backplane.ui.routes.work_ref_form import form_work_ref, mark_work_ref_refused
from meho_backplane.ui.templating import get_templates

__all__ = ["build_operations_router", "operations_page_path"]

log = structlog.get_logger(__name__)

#: Maximum free-text query length accepted by the search partial. Matches
#: the kb surface's cap: bounds the URL representation and keeps an
#: operator's verbatim query out of server logs at length.
_MAX_QUERY_LENGTH: Final[int] = 500

#: Maximum ``connector_id`` length accepted on the query string. A
#: ``<impl_id>-<version>`` id is short; bounding the wire shape rejects an
#: oversized paste at the form boundary (422) rather than forwarding it
#: into :func:`parse_connector_id`.
_MAX_CONNECTOR_ID_LENGTH: Final[int] = 256

#: Number of ranked search hits to request from the meta-tool. The hybrid
#: retriever clamps its own ``limit`` to 50; 25 is a comfortable launcher
#: page that keeps the first paint fast.
_SEARCH_LIMIT: Final[int] = 25

#: Page size for the group-browse listing (empty query). Real connectors
#: carry O(10) groups; 100 keeps every one on one page.
_GROUPS_LIMIT: Final[int] = 100

#: Maximum ``op_id`` length accepted on the preview form. An op id is the
#: descriptor's natural-key string (``vault.kv.read``,
#: ``POST:/repos/{owner}/{repo}/issues``); bounding the wire shape rejects
#: an oversized paste at the form boundary (422) rather than forwarding it.
_MAX_OP_ID_LENGTH: Final[int] = 512

#: Maximum target-name length accepted on the preview form. A target name
#: is a short slug (``prod-k8s``); the bound protects the form parse
#: against a paste-from-clipboard accident.
_MAX_TARGET_LENGTH: Final[int] = 256

#: Maximum raw ``params`` JSON length accepted on the preview / call form.
#: The params editor is a free-form JSON textarea; 64 KiB is a comfortable
#: ceiling for a real op's arguments while bounding the body parse against
#: an oversized paste. The CSRF middleware already caps the buffered body
#: at 256 KiB; this is the surface-specific, friendlier-error bound.
_MAX_PARAMS_LENGTH: Final[int] = 64 * 1024

#: Maximum ``preview_hash`` length accepted on the run form. The hash is a
#: SHA-256 hex string (64 characters) from a prior preview of the same call;
#: a destructive op needs it to wait for approval (#5015).
_MAX_PREVIEW_HASH_LENGTH: Final[int] = 128

#: Module-level ``Depends`` closures -- built once (rather than inline) to
#: satisfy ruff B008, matching the approvals / kb / connectors routers.
#: The preview + call POSTs take every role, as REST ``/api/v1/operations/call``
#: and the MCP ``call_operation`` tool do; the policy gate decides.
_require_operator = Depends(require_ui_operator)
_require_call_role = Depends(require_ui_call_role)
_require_any_role = Depends(require_ui_any_role)
_role_probe_dep = Depends(resolve_role_probe)


async def _resolve_operator(session: UISessionContext) -> Operator:
    """Reconstruct the full :class:`Operator` from the BFF session.

    The meta-tools need a real :class:`Operator` (they read
    ``operator.tenant_id`` for the tenant-scoped queries). Mirrors the
    connectors role-probe lift (these are read-only routes, like the
    connectors detail page): load the decrypted session row and re-verify
    its access token through the chassis JWT chain via
    :func:`~meho_backplane.ui.auth.refresh.verify_access_token_with_refresh`,
    which silently refreshes once on the ``token_expired`` 401 before
    re-verifying -- so an expired-but-refreshable token serves the surface
    instead of 401-ing mid-session. The JWT round-trip catches a
    same-session role demotion the next time the operator browses; caching
    a role on the session row would extend the demotion's effective window
    to the session's absolute TTL.

    Raises :class:`fastapi.HTTPException` 401 when the session was revoked
    / expired between the middleware check and here, or when the refresh
    attempt itself fails (``session_expired`` -- the BFF error handler maps
    it to a login redirect for HTML requests).
    """
    decrypted = await load_fresh_session(session.session_id)
    if decrypted is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="ui_session_required",
        )
    settings = get_settings()
    _refreshed, operator = await verify_access_token_with_refresh(
        decrypted,
        expected_audience=settings.keycloak_audience,
        request_tenant=session.tenant_id,
    )
    return operator


def _is_htmx(request: Request) -> bool:
    """Return whether *request* is an HTMX-driven fetch (case-insensitive)."""
    return request.headers.get("hx-request", "").lower() == "true"


async def _list_connectors(operator: Operator) -> list[dict[str, Any]]:
    """Project the visible connectors into the picker's option shape.

    Populates the picker from the same listing
    (:func:`list_ingested_connectors`) ``GET /api/v1/connectors`` serves, so
    every option's ``value`` is a ``<impl_id>-<version>`` id that resolves
    through the dispatcher (#773). The bare product slug is never emitted.
    Only dispatchable (``state == "ingested"``) connectors are selectable --
    a ``state == "registered"`` connector has no operations to browse yet,
    so listing it as a picker option would dead-end on every search.
    """
    items = await list_ingested_connectors(operator=operator)
    return [
        {
            "connector_id": item.connector_id,
            "product": item.product,
            "enabled_operation_count": item.enabled_operation_count,
        }
        for item in items
        if item.state == "ingested"
    ]


async def _descriptor_ids_for_op_ids(
    *,
    tenant_id: uuid.UUID,
    product: str,
    version: str,
    impl_id: str,
    op_ids: list[str],
) -> dict[str, uuid.UUID]:
    """Map each *op_id* to its enabled descriptor's UUID, tenant-scoped.

    Search hits carry only ``op_id`` (a string); the detail-drawer route is
    keyed on the descriptor ``id`` (a UUID). This resolves the link target
    for each hit without a per-hit round-trip: one query over the
    connector's natural key, scoped to built-in (``tenant_id IS NULL``) +
    this tenant's rows -- the same visibility the meta-tools enforce. An
    op_id absent from the map (disabled, cross-tenant) simply renders
    without a drawer link rather than a dead one.
    """
    if not op_ids:
        return {}
    sessionmaker = get_sessionmaker()
    async with sessionmaker() as db_session:
        result = await db_session.execute(
            select(EndpointDescriptor.op_id, EndpointDescriptor.id).where(
                EndpointDescriptor.product == product,
                EndpointDescriptor.version == version,
                EndpointDescriptor.impl_id == impl_id,
                EndpointDescriptor.op_id.in_(op_ids),
                enabled_for_tenant_clause(tenant_id=tenant_id),
                (EndpointDescriptor.tenant_id.is_(None))
                | (EndpointDescriptor.tenant_id == tenant_id),
            )
        )
        # First row per op_id wins. Either bucket resolves to a real
        # descriptor the drawer can open; this is only a link target, not a
        # dispatch decision, so the tenant-vs-global precedence the
        # meta-tools enforce on the actual read does not need replicating
        # here. ``setdefault`` keeps it deterministic per query.
        mapping: dict[str, uuid.UUID] = {}
        for op_id, desc_id in result.all():
            mapping.setdefault(op_id, desc_id)
        return mapping


# code-quality-allow: function-size -- a FastAPI route-registration factory.
# Every ``@router.<verb>`` handler must be declared INSIDE the factory (so a
# test app can build parallel routers without shared route state -- the
# convention every UI surface router follows, mirroring the kb router's same
# escape valve). The seven handler stubs are thin -- each delegates straight
# to a module-level ``_render_*`` helper -- so the length is decorator
# boilerplate, not logic; splitting the factory would break the registration
# idiom for no readability gain.
def build_operations_router() -> APIRouter:
    """Construct the ``/ui/operations*`` :class:`APIRouter`.

    Factory function (not a module-level constant) so a test app can
    construct parallel routers without shared route state -- the convention
    every surface router (approvals / kb / connectors) follows. Registered
    ahead of the stubs aggregate in
    :func:`meho_backplane.ui.routes.build_router`.
    """
    router = APIRouter(tags=["ui-operations"])

    # NOTE: the literal ``search`` / ``preview`` / ``call`` segments and the
    # ``descriptor/{id}`` + ``run/{id}`` routes are registered BEFORE the bare
    # ``/ui/operations`` index so the first-match-wins lookup is
    # unambiguous; the only ``{param}`` routes sit under the distinct
    # ``/ui/operations/descriptor/`` and ``/ui/operations/run/`` prefixes, so
    # the literal ``search`` can never bind as a descriptor id (the ordering
    # discipline the approvals / kb routers document). ``preview`` / ``call``
    # are POST routes, so they cannot collide with the GET slug routes
    # regardless -- the ordering note is kept for consistency.

    @router.get("/ui/operations/search", response_class=HTMLResponse)
    async def operations_search(
        request: Request,
        session: UISessionContext = _require_operator,
        connector_id: str = Query(default="", max_length=_MAX_CONNECTOR_ID_LENGTH),
        q: str = Query(default="", max_length=_MAX_QUERY_LENGTH),
    ) -> HTMLResponse:
        """Render the group-browse / hybrid-search results partial.

        Empty ``q`` browses the connector's operation groups; a non-empty
        ``q`` runs the hybrid BM25 + cosine search. An unknown / not-yet-
        ingested ``connector_id`` renders the typed 404 / ingest-hint
        panel, not an empty 200.
        """
        return await _render_results(request, session, connector_id, q)

    @router.get("/ui/operations/descriptor/{descriptor_id}", response_class=HTMLResponse)
    async def operations_descriptor(
        request: Request,
        descriptor_id: uuid.UUID,
        session: UISessionContext = _require_operator,
        role_probe: OperatorRoleProbe = _role_probe_dep,
    ) -> HTMLResponse:
        """Render the operation detail drawer fragment (read-only).

        ``llm_instructions`` is threaded into the template context ONLY when
        the role probe says tenant_admin -- a plain operator's render never
        carries the per-op agent prompt in its body (the RBAC trap).
        """
        return await _render_drawer(request, session, descriptor_id, role_probe)

    @router.post("/ui/operations/preview", response_class=HTMLResponse)
    async def operations_preview(
        request: Request,
        session: UISessionContext = _require_any_role,
        connector_id: str = Form(max_length=_MAX_CONNECTOR_ID_LENGTH),
        op_id: str = Form(max_length=_MAX_OP_ID_LENGTH),
        target: str = Form(default="", max_length=_MAX_TARGET_LENGTH),
        params: str = Form(default="", max_length=_MAX_PARAMS_LENGTH),
        work_ref: str = Form(default=""),
    ) -> HTMLResponse:
        """Render the read-only request **preview** fragment (no dispatch).

        CSRF-gated by the ``ui/csrf.py`` middleware (a ``POST`` under
        ``/ui/``). Every role may ask, like on REST; the policy gate
        decides. Resolves the same op +
        target + params a real dispatch would and renders the literal
        would-be HTTP request -- ``method`` / ``resolved_path`` / ``query``
        / ``redacted_body`` -- WITHOUT sending it and WITHOUT writing an
        audit row. Operator-input faults land inside the rendered envelope
        (``status="error"`` / ``"unavailable"``); a missing target name
        surfaces as an inline ``400`` form error. The run window sends its
        ``work_ref`` field too. The preview checks it as the call does, and
        shows a ticket id that breaks the rule as the rule text (status
        ``422``).
        """
        return await _render_preview(
            request, session, connector_id, op_id, target, params, work_ref
        )

    @router.get("/ui/operations/run/{descriptor_id}", response_class=HTMLResponse)
    async def operations_run(
        request: Request,
        descriptor_id: uuid.UUID,
        session: UISessionContext = _require_operator,
        target: str = Query(default="", max_length=_MAX_TARGET_LENGTH),
    ) -> HTMLResponse:
        """Render the run-confirm modal fragment for *descriptor_id* (T3).

        The unmissable safety gate before a dispatch: shows the op's
        ``safety_level`` / ``requires_approval`` banner, the target /
        params / optional ``work_ref`` inputs, and a confirm button carrying
        its OWN CSRF ``hx-headers`` echo. Mints + re-sets the ``meho_csrf``
        cookie so the double-submit pair lines up after the HTMX swap rotated
        it. Run is in the OPERATOR capability set -- no tenant_admin step.
        """
        return await _render_run_modal(request, session, descriptor_id, target.strip())

    @router.get("/ui/operations/runs/{run_id}", response_class=HTMLResponse)
    async def operations_run_state(
        request: Request,
        run_id: uuid.UUID,
        session: UISessionContext = _require_any_role,
    ) -> HTMLResponse:
        """Where a Run from this page is now (#5111): the dialog asks this until it ends.

        Reads the stored run, so it works on every MEHO server process. Only
        the person who started a run reads it, and only a run started from
        this page. Any other id is 404, so no id is confirmed. Every role
        may ask: a Reader's read that takes longer than a second is polled
        here too.
        """
        operator = await _resolve_operator(session)
        try:
            row = await get_operation_run_service().poll(operator, run_id)
        except OperationRunNotFoundError as exc:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND, detail="operation_run_not_found"
            ) from exc
        if row.origin != OperationRunOrigin.DIRECT.value or not run_result_visible_to(
            row, operator
        ):
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND, detail="operation_run_not_found"
            )
        return await _render_run_state(request, operator, row)

    @router.post("/ui/operations/call", response_class=HTMLResponse)
    async def operations_call(
        request: Request,
        session: UISessionContext = _require_call_role,
        connector_id: str = Form(max_length=_MAX_CONNECTOR_ID_LENGTH),
        op_id: str = Form(max_length=_MAX_OP_ID_LENGTH),
        target: str = Form(default="", max_length=_MAX_TARGET_LENGTH),
        params: str = Form(default="", max_length=_MAX_PARAMS_LENGTH),
        work_ref: str = Form(default=""),
        preview_hash: str = Form(default="", max_length=_MAX_PREVIEW_HASH_LENGTH),
    ) -> HTMLResponse:
        """Dispatch the chosen op in-process; render the ``OperationResult`` inline.

        The highest-blast-radius action the console gains -- it executes a
        real connector op against a live target. CSRF-gated (a ``POST`` under
        ``/ui/``) and ``require_ui_call_role``-gated (a Reader's change gets
        403 before anything is dispatched or queued, like on REST; a Reader's
        read goes on, and the policy gate decides); calls
        :func:`~meho_backplane.operations.meta_tools.call_operation`
        in-process (the same BFF pattern the approvals decision POSTs use).
        The structured envelope is surfaced verbatim
        (``ok`` / ``error`` / ``denied`` / ``awaiting_approval``); the one
        ``ValueError`` the meta-tool raises (a missing target name) is mapped
        to an inline ``400`` form error so the operator stays in the modal.

        Background run (#5111): the call starts as a background run and the
        route answers within about a second, however long the operation
        takes. A quick run shows its result at once; a long one shows
        "running", and the dialog asks ``GET /ui/operations/runs/{run_id}``
        until it ends. A call with ``reveal_secret: true`` cannot run in
        the background (its answer would be stored), so it runs inline.

        ``preview_hash`` comes from the run window's preview step. A
        ``destructive`` op needs it, or MEHO refuses to store the approval
        request (#5015).
        """
        return await _render_call_result(
            request, session, connector_id, op_id, target, params, work_ref, preview_hash
        )

    @router.get("/ui/operations", response_class=HTMLResponse)
    async def operations_index(
        request: Request,
        session: UISessionContext = _require_operator,
        connector_id: str = Query(default="", max_length=_MAX_CONNECTOR_ID_LENGTH),
        q: str = Query(default="", max_length=_MAX_QUERY_LENGTH),
        op: str = Query(default="", max_length=_MAX_OP_ID_LENGTH),
        target: str = Query(default="", max_length=_MAX_TARGET_LENGTH),
    ) -> HTMLResponse:
        """Render the operations launcher, content-negotiated by ``HX-Request``.

        A picker change re-fetches this route with ``HX-Request: true`` and
        gets only the ``_results.html`` fragment; a normal navigation
        (sidebar link, bookmark, shared search URL) gets the full page.

        With ``op`` (and optionally ``target``), the full page opens the run
        window of that operation of ``connector_id``, with the target filled
        in (:func:`operations_page_path`). The address never holds a
        parameter value.
        """
        if _is_htmx(request):
            return await _render_results(request, session, connector_id, q)
        return await _render_index(request, session, connector_id, q, op=op, target=target)

    return router


async def _build_results_context(
    operator: Operator,
    connector_id: str,
    q: str,
) -> dict[str, Any]:
    """Assemble the shared results context for the page + the HTMX partial.

    Resolves groups (always, for the browse rail) and -- when ``q`` is set
    -- the ranked search hits, mapping each hit's ``op_id`` to its
    descriptor UUID so the drawer link target is concrete. The
    connector-existence taxonomy is surfaced as ``error`` /
    ``next_step`` rather than raised, so the partial renders the typed
    ingest hint inline instead of bubbling a 404 into an HTMX swap.
    """
    connector_id = connector_id.strip()
    query = q.strip()
    context: dict[str, Any] = {
        "connector_id": connector_id,
        "query": query,
        "groups": [],
        "hits": [],
        "error": None,
        "next_step": None,
    }
    if not connector_id:
        return context

    product, version, impl_id = parse_connector_id(connector_id)
    try:
        # The console shows every operation, raw ones too, and every group
        # on one page: the ``SEARCH_TYPED_FIRST`` and
        # ``GROUP_LISTING_OPERATIONS`` switches are about what an agent sees
        # (#4712, #4713).
        groups_result = await list_operation_groups(
            operator,
            {"connector_id": connector_id, "limit": _GROUPS_LIMIT, "include_raw": True},
            list_operations=False,
        )
        context["groups"] = groups_result.get("groups", [])
        if query:
            search_result = await search_operations(
                operator,
                {
                    "connector_id": connector_id,
                    "query": query,
                    "limit": _SEARCH_LIMIT,
                    "include_raw": True,
                },
            )
            hits = search_result.get("hits", [])
            desc_ids = await _descriptor_ids_for_op_ids(
                tenant_id=operator.tenant_id,
                product=product,
                version=version,
                impl_id=impl_id,
                op_ids=[h["op_id"] for h in hits],
            )
            for hit in hits:
                resolved = desc_ids.get(hit["op_id"])
                hit["descriptor_id"] = str(resolved) if resolved is not None else None
            context["hits"] = hits
    except ConnectorNotIngestedError as exc:
        # Registered-but-not-ingested: surface the typed ingest hint the
        # operator self-corrects against (mirrors api/v1/operations.py).
        context["error"] = "connector_not_ingested"
        context["next_step"] = exc.next_step
    except UnknownConnectorError:
        context["error"] = "unknown_connector"
    return context


async def _render_results(
    request: Request,
    session: UISessionContext,
    connector_id: str,
    q: str,
) -> HTMLResponse:
    """Render the ``operations/_results.html`` group-browse / search partial."""
    operator = await _resolve_operator(session)
    context = await _build_results_context(operator, connector_id, q)
    return get_templates().TemplateResponse(request, "operations/_results.html", context)


def operations_page_path(connector_id: str, op_id: str, target: str | None = None) -> str:
    """The Operations page address that opens the run window of *op_id*.

    It names the connector, the operation and the target. It never holds a
    parameter value: the person types the params in the run window.
    """
    query = {"connector_id": connector_id, "op": op_id}
    if target:
        query["target"] = target
    return f"/ui/operations?{urlencode(query)}"


async def _open_run(
    operator: Operator, connector_id: str, op_id: str, target: str
) -> dict[str, str] | None:
    """The run window the page opens for *op_id* of *connector_id*, or ``None``.

    ``None`` when the address names no operation, or one that is not an
    enabled operation of the connector for this tenant.
    """
    connector_id, op_id = connector_id.strip(), op_id.strip()
    if not connector_id or not op_id:
        return None
    product, version, impl_id = parse_connector_id(connector_id)
    found = await _descriptor_ids_for_op_ids(
        tenant_id=operator.tenant_id,
        product=product,
        version=version,
        impl_id=impl_id,
        op_ids=[op_id],
    )
    descriptor_id = found.get(op_id)
    if descriptor_id is None:
        return None
    return {"descriptor_id": str(descriptor_id), "target": target.strip()}


async def _render_index(
    request: Request,
    session: UISessionContext,
    connector_id: str,
    q: str,
    *,
    op: str = "",
    target: str = "",
) -> HTMLResponse:
    """Render the full-page launcher: picker + group list + search region."""
    operator = await _resolve_operator(session)
    context = await _build_results_context(operator, connector_id, q)
    context["connectors"] = await _list_connectors(operator)
    context["open_run"] = await _open_run(operator, connector_id, op, target)
    context["active_surface"] = "operations"
    context["page_title"] = "Operations"
    return get_templates().TemplateResponse(request, "operations/index.html", context)


async def _render_drawer(
    request: Request,
    session: UISessionContext,
    descriptor_id: uuid.UUID,
    role_probe: OperatorRoleProbe,
) -> HTMLResponse:
    """Render the operation detail drawer fragment for *descriptor_id*.

    Maps a missing / cross-tenant descriptor to 404 (the meta-tool returns
    ``None`` for both, so the two are indistinguishable to the caller). The
    ``llm_instructions`` block is threaded into the context ONLY when the
    role probe says tenant_admin -- the operator-render body never carries
    the per-op agent prompt.

    Mints a fresh CSRF token and re-sets the ``meho_csrf`` cookie on the
    drawer response so the preview form the drawer carries (Task #1880) has
    a matching double-submit pair after the HTMX swap rotated it -- the same
    cookie-desync defence the approvals detail modal applies (#1693 /
    #1754). The ``connector_id`` (``<impl_id>-<version>``) is reconstructed
    from the descriptor's natural key so the preview form can post it
    without the operator re-typing it; preview is offered only for an
    ``source_kind="ingested"`` op or a ``destructive`` op. Other typed /
    composite ops have no single literal HTTP request to preview, so their
    envelope would be ``status="unavailable"`` -- the template hides the form
    for those. A destructive typed op gets a synthetic preview (#3198).
    """
    operator = await _resolve_operator(session)
    descriptor = await describe_descriptor(operator, descriptor_id)
    if descriptor is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="operation_descriptor_not_found",
        )
    csrf_token = mint_csrf_token(str(session.session_id))
    context: dict[str, Any] = {
        "descriptor": descriptor,
        "is_tenant_admin": role_probe.is_tenant_admin,
        # Gate the per-op agent prompt server-side: only a tenant_admin
        # render carries it. A plain operator's body never contains the
        # prompt text (prompt-injection vector if leaked).
        "llm_instructions": descriptor.llm_instructions if role_probe.is_tenant_admin else None,
        # The dispatchable connector id the preview form posts back. The
        # descriptor's natural key round-trips ``parse_connector_id``.
        "connector_id": f"{descriptor.impl_id}-{descriptor.version}",
        # Preview is meaningful for an HTTP-ingested op and for a
        # destructive op (the backend builds a synthetic preview for it).
        "previewable": (
            descriptor.source_kind == "ingested" or descriptor.safety_level == "destructive"
        ),
        "csrf_token": csrf_token,
    }
    response = get_templates().TemplateResponse(request, "operations/_drawer.html", context)
    set_csrf_cookie(response, csrf_token)
    return response


async def _render_preview(
    request: Request,
    session: UISessionContext,
    connector_id: str,
    op_id: str,
    target: str,
    params: str,
    work_ref: str,
) -> HTMLResponse:
    """Render the read-only request-preview fragment for the drawer.

    Parses the free-form ``params`` JSON textarea server-side (a malformed
    body is a typed inline error, not a 422), forwards the ``target`` name to
    the meta-tool's bare-string shape, then calls :func:`preview_operation`
    in-process. The structured envelope (``status`` of ``"ok"`` / ``"error"``
    / ``"unavailable"``) is surfaced verbatim; the one ``ValueError`` the
    meta-tool raises (a missing target name -- the empty-string / dict-
    without-name case) is mapped to an inline ``400`` form error, replicating
    the REST route's ``try/except ValueError``.

    A blank target field sends no target (see :func:`_form_target`), so a
    target-less op previews; an op that needs a target answers
    ``target_required``, shown as that inline ``400``.

    No dispatch, no audit row -- the meta-tool guarantees both.
    """
    operator = await _resolve_operator(session)

    try:
        parsed_params = _parse_params_field(params)
    except ValueError as exc:
        return _render_preview_form_error(request, connector_id, op_id, target, params, str(exc))
    # The ticket id of the form, as the call checks it. One that breaks the
    # rule is a ``422`` with the rule text, which the page swaps in
    # (``work-ref-refused.js``).
    try:
        form_work_ref(work_ref)
    except HTTPException as exc:
        refused = _render_preview_form_error(
            request, connector_id, op_id, target, params, str(exc.detail)
        )
        mark_work_ref_refused(refused)
        return refused

    arguments: dict[str, Any] = {
        "connector_id": connector_id,
        "op_id": op_id,
        "target": _form_target(target),
        "params": parsed_params,
    }
    # This page also sends the call, so a preview with ``reveal_secret: true``
    # says what that call does here, in the order of the call. The ticket id
    # of the form is checked above. Then the second sign-in: without a fresh
    # one the call does not run and shows the link to sign in again; so does
    # its preview.
    if asks_reveal(parsed_params):
        form = _CallForm(connector_id, op_id, _form_target(target), parsed_params, work_ref, "")
        arguments = form.arguments()
        if not await has_fresh_secret_sign_in(operator, session.session_id):
            return _render_sign_in_needed(request, connector_id, op_id, form.target)
    envelope = await preview_operation(operator, arguments, console_value_page=True)
    # #136: target-resolution failures now ride the envelope (``target_required``
    # / ``no_target``) instead of raising. Render them as the drawer's inline
    # form error rather than a preview result, preserving the pre-#136 UX; every
    # other envelope status renders normally below.
    resolution_error = _target_resolution_error_message(envelope)
    if resolution_error is not None:
        return _render_preview_form_error(
            request, connector_id, op_id, target, params, resolution_error
        )

    context: dict[str, Any] = {
        "envelope": envelope,
        "error_message": None,
        "connector_id": connector_id,
        "op_id": op_id,
        "target": target,
        "params": params,
    }
    return get_templates().TemplateResponse(request, "operations/_preview.html", context)


def _form_target(target: str) -> str | None:
    """Return the target name of the form field, or ``None`` when it is blank.

    A blank field means "no target", the same as the CLI and MCP with no
    target. An empty string would make the meta-tool answer
    ``target_required`` also for an op that needs no target (#5705). An op
    that does need one still answers ``target_required`` for ``None``.
    """
    return target.strip() or None


def _parse_params_field(params: str) -> dict[str, Any]:
    """Parse the preview form's free-form ``params`` JSON into a dict.

    A blank field is the empty-params case (``{}``). A non-blank field must
    be a JSON **object**; a malformed body or a non-object JSON value
    (a list, a bare scalar) raises :class:`ValueError` with an operator-
    legible message the caller renders inline -- the meta-tool's
    ``params`` contract is a dict.
    """
    text = params.strip()
    if not text:
        return {}
    try:
        value = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ValueError(f"params is not valid JSON: {exc.msg} (line {exc.lineno})") from exc
    if not isinstance(value, dict):
        raise ValueError('params must be a JSON object (e.g. {"path": "secret/data/app"}).')
    return value


#: Dispatcher envelope ``error_code``\ s for a target-**resolution** failure
#: (#136). As of #136 the meta-tool returns these inside the envelope rather
#: than raising ``ValueError``; the BFF renders them as an inline form error
#: (the drawer's UX) rather than a dispatch result, preserving the pre-#136
#: "blank target -> inline 400" behavior. A supplied-but-unresolvable name
#: (``no_target``), which used to escape as a 404 that tore the operator out of
#: the drawer, now folds into the same inline form error.
#: ``target_invalid_type`` (#2110) is included for completeness — the drawer's
#: form field always posts a string, so it cannot trip that mode itself, but
#: the set documents *every* target-failure ``error_code`` the meta-tool emits.
_TARGET_RESOLUTION_ERROR_CODES: Final = frozenset(
    {"target_required", "target_invalid_type", "no_target", "ambiguous_target"}
)


def _target_resolution_error_message(envelope: dict[str, Any]) -> str | None:
    """Return the message when *envelope* is a target-resolution failure, else ``None``.

    ``None`` for a successful preview/dispatch or a non-target error (e.g.
    ``unknown_op`` / ``no_connector``) — those render as a normal envelope in
    the result/preview fragment. #136.
    """
    if envelope.get("status") != "error":
        return None
    extras = envelope.get("extras") or {}
    if extras.get("error_code") in _TARGET_RESOLUTION_ERROR_CODES:
        error = envelope.get("error")
        return error if isinstance(error, str) else "target did not resolve"
    return None


def _render_preview_form_error(
    request: Request,
    connector_id: str,
    op_id: str,
    target: str,
    params: str,
    message: str,
) -> HTMLResponse:
    """Render the preview fragment with an inline form error (HTTP 400).

    Covers the malformed-``params`` case and the missing-target-name
    ``ValueError`` the meta-tool raises (the REST route's hard 400). The
    fragment carries ``error_message`` and no ``envelope`` so the template
    renders the alert instead of a request preview; the ``400`` status lets
    a caller distinguish a form fault from a successful in-envelope render.
    """
    context: dict[str, Any] = {
        "envelope": None,
        "error_message": message,
        "connector_id": connector_id,
        "op_id": op_id,
        "target": target,
        "params": params,
    }
    return get_templates().TemplateResponse(
        request,
        "operations/_preview.html",
        context,
        status_code=status.HTTP_400_BAD_REQUEST,
    )


async def _render_run_modal(
    request: Request,
    session: UISessionContext,
    descriptor_id: uuid.UUID,
    target: str = "",
) -> HTMLResponse:
    """Render the run-confirm modal fragment for *descriptor_id* (T3).

    Maps a missing / cross-tenant descriptor to 404 (the meta-tool returns
    ``None`` for both). Mints a fresh CSRF token and re-sets the
    ``meho_csrf`` cookie so the confirm button's own ``hx-headers`` echo
    lines up after the HTMX swap rotated it -- the same cookie-desync defence
    the drawer + approvals modal apply (#1693 / #1754). The dispatchable
    ``connector_id`` (``<impl_id>-<version>``) is reconstructed from the
    descriptor's natural key so the confirm POST carries it without the
    operator re-typing it (re-deriving it from the bare product slug would
    404 -- the load-bearing connector_id-shape footgun).

    The confirm step is UNMISSABLE for any state-changing op: the template
    renders a prominent ``safety_level`` / ``requires_approval`` banner. A
    ``safety_level != "safe"`` op (caution / dangerous / destructive) or a
    ``requires_approval`` op gets the warning treatment; the run is still
    OPERATOR-tier (no tenant_admin step), and the policy gate -- not RBAC --
    is what escalates a ``requires_approval`` op to ``awaiting_approval``.
    """
    operator = await _resolve_operator(session)
    descriptor = await describe_descriptor(operator, descriptor_id)
    if descriptor is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="operation_descriptor_not_found",
        )
    csrf_token = mint_csrf_token(str(session.session_id))
    # A non-"safe" op (caution / dangerous / destructive) OR an op the policy gate would
    # route to approval needs the loud confirm treatment. Computed here so
    # the template's banner branch is a single boolean.
    requires_confirmation = descriptor.safety_level != "safe" or descriptor.requires_approval
    context: dict[str, Any] = {
        "descriptor": descriptor,
        # The dispatchable connector id the confirm POST posts back; the
        # descriptor's natural key round-trips ``parse_connector_id``.
        "connector_id": f"{descriptor.impl_id}-{descriptor.version}",
        "requires_confirmation": requires_confirmation,
        "csrf_token": csrf_token,
        # The target the page address named, filled into the target field.
        "target": target,
    }
    response = get_templates().TemplateResponse(request, "operations/_run_modal.html", context)
    set_csrf_cookie(response, csrf_token)
    return response


@dataclass(frozen=True)
class _CallForm:
    """The fields of one ``POST /ui/operations/call``, with the params parsed."""

    connector_id: str
    op_id: str
    target: str | None
    params: dict[str, Any]
    work_ref: str
    preview_hash: str

    def arguments(self) -> dict[str, Any]:
        """The arguments of the call. A ticket id that breaks the rule is a ``422``."""
        arguments: dict[str, Any] = {
            "connector_id": self.connector_id,
            "op_id": self.op_id,
            "target": self.target,
            "params": self.params,
        }
        # ``work_ref`` is an opaque per-op override; bind it only when non-empty so
        # a bare run does not clobber an ambient ``Meho-Work-Ref`` (#1657).
        work_ref_value = form_work_ref(self.work_ref)
        if work_ref_value:
            arguments["work_ref"] = work_ref_value
        # The hash of the preview the run window showed. A destructive op needs it
        # to wait for approval; the dispatcher checks that it matches this exact
        # call (#3197). Bound only when set, so other runs stay unchanged.
        preview_hash_value = self.preview_hash.strip()
        if preview_hash_value:
            arguments["preview_hash"] = preview_hash_value
        return arguments


async def _render_call_result(
    request: Request,
    session: UISessionContext,
    connector_id: str,
    op_id: str,
    target: str,
    params: str,
    work_ref: str,
    preview_hash: str = "",
) -> HTMLResponse:
    """Dispatch the op in-process and render the ``OperationResult`` inline (T3).

    Parses the free-form ``params`` JSON server-side (a malformed body is a
    typed inline error, not a 422), threads an optional ``work_ref``, then
    calls :func:`call_operation` in-process. The dispatcher's contract is
    "always return a structured result": ``ok`` / ``error`` / ``denied`` /
    ``awaiting_approval`` all come back INSIDE the envelope (HTTP 200), never
    as 4xx. The one ``ValueError`` the meta-tool raises (a missing target
    name -- the empty-string / dict-without-name case) is mapped to an inline
    ``400`` form error, replicating the REST route's ``try/except ValueError``.

    A blank target field sends no target (see :func:`_form_target`), so a
    target-less op runs; an op that needs a target answers
    ``target_required``, shown as that inline ``400``.

    A ``reveal_secret: true`` in ``params`` is one try to show secret values
    (:func:`_render_reveal_call`). Other calls start a background run.
    """
    operator = await _resolve_operator(session)

    try:
        parsed_params = _parse_params_field(params)
    except ValueError as exc:
        return _render_call_form_error(request, connector_id, op_id, str(exc))

    form = _CallForm(
        connector_id, op_id, _form_target(target), parsed_params, work_ref, preview_hash
    )
    if asks_reveal(parsed_params):
        return await _render_reveal_call(request, session, operator, form)
    return await _start_background_run(request, operator, form.arguments())


async def _render_reveal_call(
    request: Request, session: UISessionContext, operator: Operator, form: _CallForm
) -> HTMLResponse:
    """One call with ``reveal_secret``: one try. Its one audit row is written here, last.

    The try starts here. From here on, every try writes exactly one
    ``secret_value.web_console`` audit row, after the outcome is known:
    released, refused (the sign-in is too old, or the route refuses the
    request, for example a ticket id that is too long, which keeps its
    ``422``), or ``failed``: with the reason from the run status when the
    answer has no released value (also for a target that does not resolve),
    and with ``error`` when the try stops on an exception. The answer holds
    the values only when the written row says ``released``.
    """
    attempt = DirectTry()
    late = partial(
        _render_sign_in_needed,
        request,
        form.connector_id,
        form.op_id,
        form.target,
        during_read=True,
    )
    try:
        response = await _try_reveal_call(request, session, operator, form, attempt)
    finally:
        written = await write_secret_value_row(
            operator,
            reason=attempt.reason,
            outcome=attempt.outcome,
            session_id=session.session_id,
            op_id=form.op_id,
            connector_id=form.connector_id,
            target=form.target,
            late_answer=late,
        )
    return response if written == attempt.reason else late()


async def _try_reveal_call(
    request: Request,
    session: UISessionContext,
    operator: Operator,
    form: _CallForm,
    attempt: DirectTry,
) -> HTMLResponse:
    """Run the call with ``reveal_secret`` inline and build its answer.

    It runs only when the person's second sign-in is at most 5 minutes old
    (:mod:`~meho_backplane.ui.routes.secret_values.sign_in`); without it
    nothing runs and the result shows the link to sign in again. *attempt*
    gets the reason of an exit only after the answer of that exit is built,
    so a try that stops on an exception keeps ``error``. A page that
    releases the values says ``Cache-Control: no-store`` and
    ``Pragma: no-cache`` (:mod:`meho_backplane.no_store`), so no browser or
    proxy keeps them. Other pages keep the usual headers.
    """
    try:
        arguments = form.arguments()
    except HTTPException:
        # The route refuses the request: a ticket id that breaks the rule.
        attempt.reason = REQUEST_REFUSED
        raise
    # A call that shows secret values runs only with a fresh second sign-in.
    if not await has_fresh_secret_sign_in(operator, session.session_id):
        sign_in = _render_sign_in_needed(request, form.connector_id, form.op_id, form.target)
        return attempt.ends(sign_in, SIGN_IN_TOO_OLD)
    # A call that shows secret values cannot run in the background: its
    # answer would be stored on the run. It runs here and answers when it ends.
    with answer_scope() as mark:
        envelope = await call_operation(operator, arguments, console_value_page=True)
    response = await _render_call_envelope(
        request, operator, form.connector_id, form.op_id, envelope, holds_secret=mark.holds_secret
    )
    if mark.holds_secret:
        # The answer goes out only when the written row says ``released``.
        return attempt.ends(set_no_store(response), None)
    # The run ended and MEHO put no value back: the row says why, from
    # the status. A target that does not resolve is a run ``error`` here.
    return attempt.ends(response, unmarked_run_reason(envelope.get("status")), FAILED)


async def _render_call_envelope(
    request: Request,
    operator: Operator,
    connector_id: str,
    op_id: str,
    envelope: dict[str, Any],
    *,
    holds_secret: bool,
) -> HTMLResponse:
    """The result region of an inline call: the envelope, or the form error.

    *holds_secret* marks every view with ``hx-history="false"``, so htmx
    keeps no page-history copy of it.
    """
    # #136: target-resolution failures ride the envelope (``target_required`` /
    # ``no_target``) instead of raising; render them as the inline form error,
    # preserving the pre-#136 UX. Every other envelope status renders normally.
    resolution_error = _target_resolution_error_message(envelope)
    if resolution_error is not None:
        return _render_call_form_error(
            request, connector_id, op_id, resolution_error, holds_secret=holds_secret
        )

    context: dict[str, Any] = {
        "envelope": envelope,
        "error_message": None,
        "connector_id": connector_id,
        "op_id": op_id,
        # Step k of N when the parked request is one of two or more pending
        # requests under its change ticket (#3596); the notice then links to
        # the ticket's oldest-first view.
        "chain": await parked_request_chain(operator.tenant_id, envelope),
        # A result with a value: htmx keeps no page-history copy of it.
        "holds_secret": holds_secret,
    }
    return get_templates().TemplateResponse(request, "operations/_result.html", context)


def _render_sign_in_needed(
    request: Request,
    connector_id: str,
    op_id: str,
    target: str | None,
    *,
    during_read: bool = False,
) -> HTMLResponse:
    """The result region when the call did not run: the link to sign in again.

    The sign-in comes back to the Operations page with the same connector,
    operation and target; the person sends the params again.
    """
    context: dict[str, Any] = {
        "envelope": None,
        "error_message": None,
        "connector_id": connector_id,
        "op_id": op_id,
        "chain": None,
        "sign_in_url": secret_sign_in_link(operations_page_path(connector_id, op_id, target)),
        "during_read": during_read,
    }
    return get_templates().TemplateResponse(request, "operations/_result.html", context)


async def _start_background_run(
    request: Request, operator: Operator, arguments: dict[str, Any]
) -> HTMLResponse:
    """Start the call as a background run and answer after a short wait (#5111).

    The run has the same governed dispatch, claim and audit row as the
    inline call. A quick run shows its result at once; a long one shows
    "running", and the dialog asks :func:`_render_run_state` again until it
    ends. Closing the dialog does not stop the run.
    """
    service = get_operation_run_service()
    run_id = await service.submit_call(operator, arguments)
    row = await service.poll(operator, run_id)
    row = await service.wait_until_done(operator, row, wait_seconds=ANSWER_WAIT_SECONDS)
    log.info(
        "ui_operation_run_started",
        operation_run_id=str(run_id),
        op_id=row.op_id,
        run_status=row.status,
        operator_sub=operator.sub,
    )
    return await _render_run_state(request, operator, row)


async def _render_run_state(
    request: Request, operator: Operator, row: OperationRun
) -> HTMLResponse:
    """Draw the run in *row*: "running", or its end, in the result region.

    A stored result shows in the same result view as an inline call. A
    target that did not resolve is the inline form error (HTTP 400), as
    before.
    """
    view = run_view(row)
    context: dict[str, Any] = {
        "run": view,
        "poll_seconds": POLL_SECONDS,
        "envelope": None,
        "error_message": None,
        "connector_id": row.connector_id,
        "op_id": row.op_id,
        "chain": None,
    }
    code = status.HTTP_200_OK
    if view["state"] == "finished":
        envelope = dict(row.result or {})  # run_view says ``finished`` only for a dict
        resolution_error = _target_resolution_error_message(envelope)
        if resolution_error is not None:
            context["error_message"] = resolution_error
            code = status.HTTP_400_BAD_REQUEST
        else:
            context["envelope"] = envelope
            context["chain"] = await parked_request_chain(operator.tenant_id, envelope)
    return get_templates().TemplateResponse(
        request, "operations/_run_state.html", context, status_code=code
    )


def _render_call_form_error(
    request: Request,
    connector_id: str,
    op_id: str,
    message: str,
    *,
    holds_secret: bool = False,
) -> HTMLResponse:
    """Render the result fragment with an inline form error (HTTP 400).

    Covers the malformed-``params`` case and the missing-target-name
    ``ValueError`` the meta-tool raises (the REST route's hard 400). The
    fragment carries ``error_message`` and no ``envelope`` so the template
    renders the alert instead of a dispatch result; the ``400`` status lets a
    caller distinguish a form fault from a structured in-envelope status.
    """
    context: dict[str, Any] = {
        "envelope": None,
        "error_message": message,
        "connector_id": connector_id,
        "op_id": op_id,
        "chain": None,
        "holds_secret": holds_secret,
    }
    return get_templates().TemplateResponse(
        request,
        "operations/_result.html",
        context,
        status_code=status.HTTP_400_BAD_REQUEST,
    )
