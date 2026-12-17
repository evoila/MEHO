# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""``/api/v1/operations/*`` -- REST surface mirroring the operation meta-tools.

G0.6-T8 (#399) of Initiative #388. Four routes mounted at
``/api/v1/operations/*`` mirroring the three agent meta-tools defined in
:mod:`meho_backplane.operations.meta_tools` plus a descriptor-inspection
diagnostic. The CLI verbs ``meho operation groups`` / ``meho operation
search`` / ``meho operation call`` and the operator UI consume this
surface; the MCP tool registrations
(:mod:`meho_backplane.mcp.tools.operations`) wrap the same handlers for
the agent transport.

* ``GET /api/v1/operations/groups?connector_id=...`` -- list enabled groups.
  Operator role.
* ``GET /api/v1/operations/search?connector_id=...&q=...&group=...&limit=...``
  -- hybrid retrieval. ``q`` is the canonical free-text query param
  (``query`` is the deprecated alias, #1854). Operator role.
* ``POST /api/v1/operations/call`` (body: ``CallOperationBody``) --
  invoke the dispatcher. Operator role.
* ``POST /api/v1/operations/result-query`` (body: ``ResultQueryBody``) --
  read a window of rows back from a JSONFlux result handle (#3179). The
  REST twin of the MCP ``result_query`` tool: both wrap the same
  transport-neutral core (:func:`read_result_window`), so a REST consumer
  that receives a reduced ``handle`` from ``/call`` is no longer at a dead
  end. Operator role.
* ``GET /api/v1/operations/{descriptor_id}`` -- inspect a single
  descriptor row including ``llm_instructions``. Tenant-admin role
  because ``llm_instructions`` is the per-op agent prompt (leaking it
  to a read-only operator amounts to a prompt-injection vector).

Tenant scoping is applied inside the meta-tool handlers, which read
``operator.tenant_id`` from the JWT-validated :class:`Operator`. The
route layer is a thin Pydantic + Depends wrapper.
"""

from __future__ import annotations

import inspect
import uuid
from collections.abc import Callable
from typing import Annotated, Any

import structlog
from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response
from fastapi import status as http_status
from fastapi.openapi.models import Example
from pydantic import BaseModel, ConfigDict, Field
from pydantic.json_schema import SkipJsonSchema

from meho_backplane.api.v1._freetext_filter import (
    FREE_TEXT_Q_DESCRIPTION,
    resolve_free_text_filter,
)
from meho_backplane.auth.operator import Operator, TenantRole
from meho_backplane.auth.rbac import require_call_role, require_role
from meho_backplane.no_store import answer_scope, set_no_store
from meho_backplane.operation_picks.recorder import (
    recorded_background_call,
    recorded_call,
    recorded_search,
)
from meho_backplane.operations._secret_values import REVEAL_NOT_IN_BACKGROUND, asks_reveal
from meho_backplane.operations.approval_queue import (
    ApprovalNotFoundError,
    ResultAccessForbiddenError,
)
from meho_backplane.operations.approved_reveal import (
    RevealFetchRefusedError,
    refused_approved_call,
    run_approved_call_for_requester,
)
from meho_backplane.operations.caller_gone import watch_caller
from meho_backplane.operations.governed_subops import GovernedSubopsResponse
from meho_backplane.operations.meta_tools import (
    CallOperationBody,
    ConnectorNotIngestedError,
    OperationDescriptor,
    PreviewOperationBody,
    PreviewOperationResponse,
    UnknownConnectorError,
    UnknownOperationError,
    call_operation,
    describe_descriptor,
    list_operation_groups,
    preview_operation,
    search_operations,
)
from meho_backplane.operations.operation_run_service import (
    DispatchWrapper,
    get_operation_run_service,
)
from meho_backplane.operations.result_query import (
    DEFAULT_LIMIT,
    MAX_LIMIT,
    QueryContractError,
    ResultHandleNotFoundError,
    ResultQueryOutputTooLargeError,
    ResultQuerySpec,
    ResultQueryTimeoutError,
    ResultReadRejectedError,
    read_result_window,
    run_result_query,
)
from meho_backplane.operations.reveal_console_only import REVEAL_FLAG_TEXT

#: Shared OpenAPI metadata for the ``connector_id`` query param on the
#: ``/groups`` and ``/search`` routes. The format is ``<impl_id>-<version>``
#: (NOT the bare product slug) — documented inline so the generated
#: ``/openapi.json`` the agent and operators read carries the contract,
#: rather than it living only in ``docs/cross-repo/connector-ingestion.md``.
_CONNECTOR_ID_DESCRIPTION = (
    "Connector implementation id in `<impl_id>-<version>` form — e.g. "
    "`gh-rest-3`, `vault-1.x`, `k8s-1.x`. NOT the bare product "
    "name (`vault`, `gh`): a bare product slug names no connector "
    "and returns 404. Discover valid ids via `GET /api/v1/connectors`."
)
_CONNECTOR_ID_EXAMPLES: dict[str, Example] = {
    "gh_rest": Example(
        summary="GitHub REST (generic, ingested)",
        value="gh-rest-3",
    ),
    "vault": Example(
        summary="HashiCorp Vault (typed)",
        value="vault-1.x",
    ),
    "k8s": Example(
        summary="Kubernetes (typed)",
        value="k8s-1.x",
    ),
}

__all__ = ["router"]

_log = structlog.get_logger(__name__)

router = APIRouter(prefix="/api/v1/operations", tags=["operations"])

#: Module-level Depends closures -- required to satisfy ruff B008 (mutable
#: calls in default argument positions are disallowed). Same pattern as
#: :mod:`meho_backplane.api.v1.targets` and
#: :mod:`meho_backplane.api.v1.retrieve`.
_require_operator = Depends(require_role(TenantRole.OPERATOR))
#: For the ``POST`` routes that only read (a preview, a result read).
_require_operator_read = Depends(require_role(TenantRole.OPERATOR, reads_only=True))
#: For the general call route: a Reader's answer depends on the operation.
_require_call_role = Depends(require_call_role)
#: For the preview route: every role may ask; the policy gate decides.
_require_any_role = Depends(require_role(TenantRole.READ_ONLY))
_require_admin = Depends(require_role(TenantRole.TENANT_ADMIN))


def connector_not_ingested_404(exc: ConnectorNotIngestedError) -> HTTPException:
    """Map :class:`ConnectorNotIngestedError` to a structured ``404``.

    The **shared** mapper for the registered-but-not-ingested 404 shape:
    ``GET /operations/groups`` (here) and ``GET /connectors/{id}/review``
    (#137) both route through it, so the two surfaces emit byte-identical
    ``{message, reason, connector_id, next_step}`` and cannot drift.

    Both the registered-but-not-ingested case and the genuinely-unknown
    case are ``404`` on REST (no resolvable connector to dispatch), but
    they stay distinguishable: this one carries a structured ``detail``
    with ``reason="connector_not_ingested"`` and the ``meho connector
    ingest …`` ``next_step`` hint, mirroring the ``state="registered"``
    row ``GET /api/v1/connectors`` already emits (#1482). An *unknown*
    connector keeps its plain-string ``detail`` (the long-form mistyped-id
    recovery hint).
    """
    return HTTPException(
        status_code=404,
        detail={
            "message": str(exc),
            "reason": "connector_not_ingested",
            "connector_id": exc.connector_id,
            "next_step": exc.next_step,
        },
    )


#: The ``include_raw`` query parameter of ``/groups`` and ``/search`` (#4712).
_INCLUDE_RAW_DESCRIPTION = (
    "Also show raw operations made from the vendor API description. Used only "
    "while the backplane switch `SEARCH_TYPED_FIRST` is on; then the default is "
    "typed and multi-step operations only, and the answer has `raw_operations`."
)


@router.get("/groups")
async def get_groups(
    connector_id: str = Query(
        min_length=1,
        description=_CONNECTOR_ID_DESCRIPTION,
        openapi_examples=_CONNECTOR_ID_EXAMPLES,
    ),
    limit: int = Query(
        default=100,
        ge=1,
        le=500,
        description=(
            "Page size. Default 100; max 500. Matches `list_targets` "
            "paging — sibling list surfaces share one ceiling "
            "(G0.18-T5 #1358)."
        ),
    ),
    cursor: str | None = Query(
        default=None,
        max_length=256,
        description=(
            "Keyset-pagination cursor: pass the last `group_key` from "
            "the previous page to fetch the next. Results are ordered "
            "by `group_key` ascending. A `null` `next_cursor` in the "
            "response means this page is the end of the listing "
            "(G0.18-T5 #1358)."
        ),
    ),
    include_raw: bool = Query(default=False, description=_INCLUDE_RAW_DESCRIPTION),
    group: str | None = Query(
        default=None,
        max_length=256,
        description=(
            "A `group_key`: list only this group. Used only while the "
            "backplane switch `GROUP_LISTING_OPERATIONS` is on; then each "
            "group also lists its typed and multi-step `operations`, and an "
            "answer ends early (with `next_cursor`) to stay under 12 KB."
        ),
    ),
    operator: Operator = _require_operator,
) -> dict[str, Any]:
    """List enabled operation groups for *connector_id*.

    Delegates to :func:`list_operation_groups`. An *unknown*
    ``connector_id`` (no operations registered for the parsed triple)
    is a ``404`` — not an empty ``200``: the empty-catalog trap was
    that a mis-shaped id looked identical to an empty connector. A
    *registered-but-not-ingested* connector (v2-registered class, zero
    DB rows) is also a ``404`` but with a structured ``detail``
    carrying ``reason="connector_not_ingested"`` and the ``meho
    connector ingest …`` ``next_step`` hint, distinct from the
    unknown-connector ``404`` (#1482). A *known* connector with zero
    enabled groups still returns ``{"groups": [], "next_cursor": null}``
    (that empty is operationally meaningful).

    Pagination is keyset on ``group_key`` (G0.18-T5 #1358); the
    response carries ``next_cursor`` set to the last returned
    ``group_key`` when a page is full, ``null`` otherwise.
    """
    try:
        return await list_operation_groups(
            operator,
            {
                "connector_id": connector_id,
                "limit": limit,
                "cursor": cursor,
                "include_raw": include_raw,
                "group": group,
            },
        )
    except ConnectorNotIngestedError as exc:
        raise connector_not_ingested_404(exc) from exc
    except UnknownConnectorError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.get("/search")
async def get_search(
    connector_id: str = Query(
        min_length=1,
        description=_CONNECTOR_ID_DESCRIPTION,
        openapi_examples=_CONNECTOR_ID_EXAMPLES,
    ),
    q: str | None = Query(
        default=None,
        min_length=1,
        description=FREE_TEXT_Q_DESCRIPTION,
    ),
    query: str | None = Query(
        default=None,
        min_length=1,
        deprecated=True,
        description="Deprecated alias for `q`; still honoured.",
    ),
    group: str | None = Query(default=None),
    limit: int = Query(default=10, ge=1, le=50),
    op_id: str | None = Query(
        default=None,
        min_length=1,
        description=(
            "Exact-op mode. Look up this one operation and return its call "
            "contract (`{operation: {...}}`: the parameter schema, examples, "
            "target rule, result shape and retry guidance) instead of ranked "
            "hits. `q`, `group` and `limit` are ignored when it is set. An "
            "unknown op_id is a 404 with `detail.reason=unknown_op`."
        ),
    ),
    include_scores: bool = Query(
        default=False,
        description=(
            "Add the ranking scores (`fused_score`, `bm25_score`, "
            "`cosine_score`) to each ranked hit. Only honoured for a "
            "tenant_admin caller; ignored for everyone else."
        ),
    ),
    include_raw: bool = Query(default=False, description=_INCLUDE_RAW_DESCRIPTION),
    operator: Operator = _require_operator,
) -> dict[str, Any]:
    """Hybrid BM25 + cosine RRF over ``endpoint_descriptor`` rows.

    Delegates to :func:`search_operations`. See its docstring for the
    full algorithm and tenant scoping. Unknown ``connector_id`` → ``404``;
    a registered-but-not-ingested connector → ``404`` with the typed
    ``connector_not_ingested`` ``detail`` (same contract as ``/groups``,
    #1482); a known connector with no matching ops returns ``200`` with
    an empty list. Every ``200`` body carries the ``outcome`` /
    ``advisory`` / ``narrowing`` fields that say why (#3670).

    ``q`` is the canonical free-text query param across the kb / memory /
    operations-search list surfaces (#1854); ``query`` is its deprecated
    alias, kept working for back-compat. Exactly one of the two is
    required: supplying neither is a ``422`` (the search has nothing to
    match), and supplying both with different values is a ``422`` rather
    than a silent pick.

    With ``op_id`` (#3668) the route skips ranking and returns one
    operation's call contract; a known connector with no such op is a
    ``404`` whose ``detail`` carries ``reason="unknown_op"``.
    """
    search_query = resolve_free_text_filter(
        q=q,
        legacy_value=query,
        legacy_name="query",
    )
    if op_id is not None:
        return await _exact_op_search(operator, connector_id, op_id)
    if search_query is None:
        raise HTTPException(
            status_code=422,
            detail=(
                "missing_query: provide a free-text query via 'q' "
                "('query' is the deprecated alias)."
            ),
        )
    arguments: dict[str, Any] = {
        "connector_id": connector_id,
        "query": search_query,
        "group": group,
        "limit": limit,
        "include_scores": include_scores,
        "include_raw": include_raw,
    }
    try:
        return await recorded_search(
            operator,
            arguments,
            transport="rest",
            run=lambda: search_operations(operator, arguments),
        )
    except ConnectorNotIngestedError as exc:
        raise connector_not_ingested_404(exc) from exc
    except UnknownConnectorError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


async def _exact_op_search(operator: Operator, connector_id: str, op_id: str) -> dict[str, Any]:
    """Run ``search_operations`` in exact-op mode and map its errors to ``404``."""
    arguments = {"connector_id": connector_id, "op_id": op_id}
    try:
        return await recorded_search(
            operator,
            arguments,
            transport="rest",
            run=lambda: search_operations(operator, arguments),
        )
    except ConnectorNotIngestedError as exc:
        raise connector_not_ingested_404(exc) from exc
    except UnknownConnectorError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except UnknownOperationError as exc:
        raise HTTPException(
            status_code=404,
            detail={"message": str(exc), **exc.as_error_data()},
        ) from exc


#: What the text of ``POST /api/v1/operations/call`` says about
#: ``reveal_secret``. It is built from the one sentence, so it is not part of
#: the docstring: :func:`_with_reveal_text` adds it.
_CALL_ROUTE_REVEAL_TEXT = (
    f"``reveal_secret``: {REVEAL_FLAG_TEXT} Such a call returns no secret value. "
    'For an operation that takes the flag, the answer is ``status: "denied"`` '
    "with the reason code ``reveal_console_only`` (``agent_reveal_refused`` for "
    "an agent). When MEHO cannot save the audit record of that refusal, the "
    'answer is ``status: "error"`` with the error code ``audit_commit_failed`` '
    "and ``retry: true``: the operation did not run. "
    "With ``async: true`` such a call is refused as bad input "
    '(``error_code="reveal_secret_with_async"``). An answer that is marked '
    "as one that holds a secret value says ``Cache-Control: no-store`` and "
    "``Pragma: no-cache`` (:mod:`meho_backplane.no_store`)."
)


def _with_reveal_text[Route: Callable[..., Any]](route: Route) -> Route:
    """Add :data:`_CALL_ROUTE_REVEAL_TEXT` to the docstring of *route*, as its last part.

    FastAPI publishes the docstring of a route as its text in the API
    description. Used under ``@router.post``, so the published text holds
    the part too.
    """
    route.__doc__ = f"{inspect.cleandoc(route.__doc__ or '')}\n\n{_CALL_ROUTE_REVEAL_TEXT}"
    return route


@router.post("/call")
@_with_reveal_text
async def post_call(
    body: CallOperationBody,
    request: Request,
    response: Response,
    operator: Operator = _require_call_role,
) -> dict[str, Any]:
    """Invoke :func:`~meho_backplane.operations.dispatch` for an op id.

    Delegates to :func:`call_operation`. The dispatcher contract is
    "always return a structured result"; errors land in the result
    envelope (``status='error'`` + ``extras.error_code``) rather than
    HTTP 4xx. The route returns 200 on a structured-error envelope so
    callers see the dispatcher's error_code in ``extras``.

    Async governed dispatch (#3079): when the body carries ``async: true``
    the route does **not** dispatch inline. It creates a durable
    ``operation_run`` row, launches the governed dispatch on a background
    task, and returns HTTP 202 + the run handle immediately —
    ``{"run_id", "status": "pending", "async": true}``. The caller polls /
    cancels via ``/api/v1/operations/runs/{handle}``; the completed
    ``OperationResult`` envelope is persisted on the run, so a dropped
    response never loses the outcome (the motivating incident: an 83s
    vendor call whose 200 was lost in transit). Default (``async`` absent /
    false) is byte-identical to the pre-#3079 synchronous path below.

    Target-failure contract (#136, completed by #2110 Option A): **every**
    target-failure mode returns HTTP 200 + the dispatcher envelope — a
    missing / empty / ``name``-less target is
    ``extras.error_code="target_required"``, a ``target`` of a wrong JSON
    type (e.g. ``target: 12345``) is
    ``extras.error_code="target_invalid_type"`` (carrying
    ``extras.received_type``), a supplied name that resolves to no live
    target is ``extras.error_code="no_target"``, and a name matching more
    than one target (alias collision) is
    ``extras.error_code="ambiguous_target"`` — the resolution codes carry
    the candidate ``matches``. No target-failure mode returns a 4xx: a
    consumer's error handling is a single switch on ``extras.error_code``.

    Caller gone (#3696): on the synchronous path a client that disconnects
    does not stop the operation. It runs to the end, and its audit row
    carries ``payload.caller_gone_at``. Use ``async: true`` for long work.
    """
    # Drop the transport-only ``async_`` control before it reaches the
    # dispatch arguments (``call_operation`` reads connector_id / op_id /
    # target / params / work_ref; ``async`` is a MEHO submit control, not
    # an op param).
    if body.run_approved_request is not None:
        return await _run_approved_call(body, response, operator)
    arguments = body.model_dump(exclude={"async_", "run_approved_request"})
    if body.async_ and asks_reveal(body.params):
        raise HTTPException(
            status_code=http_status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail={"message": REVEAL_NOT_IN_BACKGROUND, "error_code": "reveal_secret_with_async"},
        )
    if body.async_:

        async def _submit(wrap: DispatchWrapper | None) -> dict[str, Any]:
            run_id = await get_operation_run_service().submit_call(operator, arguments, wrap=wrap)
            return {"run_id": str(run_id), "status": "pending", "async": True}

        answer = await recorded_background_call(
            operator, arguments, transport="rest", submit=_submit
        )
        response.status_code = http_status.HTTP_202_ACCEPTED
        return answer
    # #6273: no browser or proxy may keep an answer that is marked as one
    # that holds a secret value.
    with answer_scope() as mark:
        async with watch_caller(request.receive):
            answer = await recorded_call(
                operator,
                arguments,
                transport="rest",
                run=lambda: call_operation(operator, arguments),
            )
    if mark.holds_secret:
        set_no_store(response)
    return answer


async def _run_approved_call(
    body: CallOperationBody, response: Response, operator: Operator
) -> dict[str, Any]:
    """Run the caller's approved request once (``run_approved_request``).

    :func:`~meho_backplane.operations.approved_reveal.run_approved_call_for_requester`.
    A refusal answers ``status="denied"`` with ``extras.error_code``;
    nothing ran. A body with ``reveal_secret: true`` in its params is
    refused (``reveal_console_only``) and uses up nothing. The answer says
    ``Cache-Control: no-store``.
    """
    request_id = body.run_approved_request
    assert request_id is not None
    if body.async_:
        raise HTTPException(
            status_code=http_status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail={
                "message": "send `run_approved_request` without `async`",
                "error_code": "run_approved_request_with_async",
            },
        )
    try:
        with answer_scope() as mark:
            result = await run_approved_call_for_requester(
                operator,
                request_id,
                connector_id=body.connector_id,
                op_id=body.op_id,
                reveal_secret=asks_reveal(body.params),
            )
    except ApprovalNotFoundError:
        return refused_approved_call(body.op_id, request_id, "approval_request_not_found")
    except ResultAccessForbiddenError:
        return refused_approved_call(body.op_id, request_id, "not_request_owner")
    except RevealFetchRefusedError as exc:
        return refused_approved_call(body.op_id, request_id, exc.code, exc.message)
    if mark.holds_secret:
        set_no_store(response)
    return result.model_dump(mode="json")


class ResultQueryBody(BaseModel):
    """POST body for ``/api/v1/operations/result-query`` (#3179).

    The REST twin of the MCP ``result_query`` tool's ``inputSchema``:
    ``handle_id`` is the UUID minted onto a reduced ``/call`` response's
    ``result.handle.handle_id`` / ``fetch_more.drill_in.example_call``, and
    ``offset`` / ``limit`` window the spilled set. The bounds mirror the MCP
    schema (``offset >= 0``; ``limit >= 1``) so the two surfaces validate
    identically; the row cap (``MAX_LIMIT``) is checked by the shared core,
    because a text value read by ``path`` counts characters and one part
    may hold more (#4994). ``extra="forbid"`` rejects unknown body fields
    with a 422, matching the sibling ``CallOperationBody`` posture.

    ``query`` (#3366) is the optional structured query: when present, the
    handle is queried server-side as one bounded read-only ``SELECT``
    (filter / project / group / aggregate) and ``offset`` / ``limit`` are
    ignored. It mirrors the MCP tool's ``query`` argument exactly (the same
    :class:`~meho_backplane.jsonflux.query.contract.ResultQuerySpec`), so the
    two surfaces stay in lockstep; there is deliberately no raw-SQL argument
    on either.
    """

    model_config = ConfigDict(extra="forbid")

    handle_id: uuid.UUID = Field(
        description=(
            "The result handle's UUID, taken from a reduced `/call` "
            "response's `result.handle.handle_id` or "
            "`fetch_more.drill_in.example_call.args.handle_id`."
        ),
    )
    offset: int = Field(
        default=0,
        ge=0,
        description=(
            "Zero-based index of the first row to return (paging mode). Page "
            "by advancing this by the previous `limit`."
        ),
    )
    # The None branch is hidden from the OpenAPI schema so the generated CLI
    # client leaves an unset limit out of the request instead of sending
    # null, which a backplane from before #4994 refuses with a 422.
    limit: Annotated[int, Field(ge=1)] | SkipJsonSchema[None] = Field(
        default=None,
        description=(
            f"Page size. Rows, and the items of an array value read by `path`: "
            f"default {DEFAULT_LIMIT}, at most {MAX_LIMIT} (a bigger value is "
            "refused). Characters of a text value read by `path`: default as "
            "many as fit the output budget; a bigger part is cut to fit. "
            "Matches the `result_query` MCP tool."
        ),
    )
    query: ResultQuerySpec | None = Field(
        default=None,
        description=(
            "Optional structured query. When present, the handle is queried "
            "server-side (filter / select / group_by / aggregate / order_by / "
            "limit) as one bounded read-only SELECT and `offset` / `limit` are "
            "ignored. Every referenced field must be a column on the handle; "
            "there is no raw-SQL argument. For a document handle, or for the "
            "fields a rows handle left out of its inline summary, send only "
            "`path` (an RFC 6901 JSON Pointer); an array value then pages with "
            "`offset` / `limit`, and a text value comes back in parts of "
            "`limit` characters from character `offset`."
        ),
    )


@router.post("/result-query")
async def post_result_query(
    body: ResultQueryBody,
    operator: Operator = _require_operator_read,
) -> dict[str, Any]:
    """Read a ``[offset : offset+limit]`` window of a JSONFlux result handle.

    Delegates to :func:`read_result_window` — the same transport-neutral
    core the MCP ``result_query`` tool wraps — so REST and MCP share the
    tenant/principal scoping and not-found semantics exactly. The tenant +
    principal come from the JWT-validated :class:`Operator`; the body carries
    no tenant, by design.

    Closes the REST dead-end #3179 named: ``POST /api/v1/operations/call``
    can *mint* a reduced ``handle`` for any set-shaped result over the
    50-row / 4 KB thresholds, but before this route a REST consumer had no
    way to read it back and had to fail closed or hand the drill-in to a
    human over MCP.

    A handle that is unknown, expired (TTL elapsed), or belongs to a
    different operator is a ``404`` with a structured ``detail`` carrying
    ``reason="handle_not_found"`` — the recoverable-miss twin of the MCP
    tool's ``-32602`` / ``data.reason=handle_not_found`` (the caller re-runs
    the operation for a fresh handle). Cross-operator access is deliberately
    indistinguishable from "not found" so the store leaks no existence
    signal across the operator boundary. A malformed ``handle_id`` (not a
    UUID) or an out-of-range ``offset`` / ``limit`` is a ``422`` at the
    Pydantic layer before the handler runs. A read refused by the result-read
    rate or capacity check (#3640) is a ``429`` with ``Retry-After``; a page
    that runs past the time budget is a ``422`` with
    ``reason="query_timeout"``, the same as a query.
    """
    if body.query is not None:
        return await _run_result_query_body(operator, body)
    try:
        return await read_result_window(operator, body.handle_id, body.offset, body.limit)
    except ResultHandleNotFoundError as exc:
        raise HTTPException(
            status_code=404,
            detail={
                "message": str(exc),
                "reason": "handle_not_found",
                "handle_id": str(body.handle_id),
            },
        ) from exc
    except QueryContractError as exc:
        raise HTTPException(
            status_code=422,
            detail={"message": str(exc), "reason": "invalid_query"},
        ) from exc
    except ResultQueryTimeoutError as exc:
        raise HTTPException(
            status_code=422,
            detail={"message": str(exc), "reason": "query_timeout"},
        ) from exc
    except ResultQueryOutputTooLargeError as exc:
        raise HTTPException(
            status_code=422,
            detail={
                "message": str(exc),
                "reason": "output_too_large",
                "delivery": "unavailable",
            },
        ) from exc
    except ResultReadRejectedError as exc:
        raise _read_rejected(exc) from exc


def _read_rejected(exc: ResultReadRejectedError) -> HTTPException:
    """Map a refused read (rate or capacity, #3640) to a ``429``."""
    return HTTPException(
        status_code=429,
        detail={
            "message": str(exc),
            "reason": exc.reason,
            "retry_after_seconds": exc.retry_after_seconds,
        },
        headers={"Retry-After": str(exc.retry_after_seconds)},
    )


async def _run_result_query_body(
    operator: Operator,
    body: ResultQueryBody,
) -> dict[str, Any]:
    """Run the structured-query branch of ``POST /result-query`` (#3366).

    The Pydantic layer already validated ``body.query`` shape (caps,
    operator/aggregate allow-lists, unknown sub-keys → 422). Field-vs-schema,
    time-budget, and output-byte violations surface from the core here: a
    contract violation is a ``422`` (``reason=invalid_query``), a timeout a
    ``422`` (``reason=query_timeout``), an over-budget result a ``422``
    (``reason=output_too_large``), and a missing handle the same ``404`` as
    the paging branch. Each carries a structured ``detail`` so the caller can
    narrow and retry.
    """
    assert body.query is not None  # guarded by the caller's branch (mypy narrowing)
    try:
        return await run_result_query(
            operator, body.handle_id, body.query, offset=body.offset, limit=body.limit
        )
    except ResultHandleNotFoundError as exc:
        raise HTTPException(
            status_code=404,
            detail={
                "message": str(exc),
                "reason": "handle_not_found",
                "handle_id": str(body.handle_id),
            },
        ) from exc
    except QueryContractError as exc:
        raise HTTPException(
            status_code=422,
            detail={"message": str(exc), "reason": "invalid_query"},
        ) from exc
    except ResultQueryTimeoutError as exc:
        raise HTTPException(
            status_code=422,
            detail={"message": str(exc), "reason": "query_timeout"},
        ) from exc
    except ResultQueryOutputTooLargeError as exc:
        raise HTTPException(
            status_code=422,
            detail={
                "message": str(exc),
                "reason": "output_too_large",
                "delivery": "unavailable",
            },
        ) from exc
    except ResultReadRejectedError as exc:
        raise _read_rejected(exc) from exc


@router.post("/preview", response_model_exclude_unset=True)
async def post_preview(
    body: PreviewOperationBody,
    operator: Operator = _require_any_role,
) -> PreviewOperationResponse:
    """Resolve an op + params to the literal would-be HTTP request, without sending.

    Delegates to :func:`preview_operation` (#1683). The read-only diagnosis
    sibling of ``POST /api/v1/operations/call``: it resolves the same op +
    target + params and returns the literal request
    (``{method, resolved_path, query, redacted_body}``) for an
    ``source_kind='ingested'`` op **instead of dispatching it**. Use it to
    diagnose a write 4xx from the inside -- the audit row persists only a
    hashed ``params_hash``, so the wire shape is otherwise unrecoverable.

    Returns ``200`` with the structured envelope; operator-input faults
    (unknown op, invalid params, unresolvable connector) land inside the
    envelope (``status="error"`` / ``status="unavailable"`` +
    ``extras.error_code``) rather than as HTTP 4xx, the same contract as
    ``/call``. Target-failure outcomes ride the envelope identically to
    ``/call`` (#136, completed by #2110): ``target_required`` for a missing /
    empty / ``name``-less target, ``target_invalid_type`` for a ``target`` of
    a wrong JSON type, ``no_target`` for a supplied-but-unresolvable name,
    ``ambiguous_target`` for a name matching more than one target — all HTTP
    200, no target-failure 4xx remains. The body is redacted
    through the same connector-boundary pipeline the response path uses;
    nothing is written to the audit row.

    Every envelope whose op resolved also carries the risk level and the
    policy verdict for this caller and target (#4923): ``safety_level``,
    ``requires_approval``, ``policy_verdict`` (``auto-execute`` /
    ``needs-approval`` / ``deny`` — what ``/call`` would do with the same
    arguments, decided by the same policy gate) and ``policy_reason``
    (the gate's reason, or ``null`` when it gives none). The envelope is
    typed as :class:`PreviewOperationResponse` for OpenAPI and the generated
    clients; only the keys the envelope carries are serialised, so the wire
    shape of every preview status is unchanged.
    """
    envelope = await preview_operation(operator, body.model_dump())
    return PreviewOperationResponse.model_validate(envelope)


@router.get("/governed-subops", response_model=GovernedSubopsResponse)
async def get_governed_subops(
    op_id: str = Query(
        min_length=1,
        description=(
            "A composite op id whose governed child ops to enumerate — e.g. "
            "`gh.composite.repo_create`."
        ),
    ),
    connector_id: str | None = Query(
        default=None,
        description=(
            "Optional connector-id override for resolving each child's "
            "best-effort safety_level; defaults to the connector the "
            "composite is registered against."
        ),
    ),
    operator: Operator = _require_operator,
) -> GovernedSubopsResponse:
    """List the governed child ops a composite may dispatch (#3349).

    The supported way to assemble a composite's standing-grant set without
    reading the connector's ``_SUB_OPS_*`` manifests in source: because child
    gating consults the grant plane on the **child** op id with no
    parent→child inheritance, each governed child needs its own grant. Each
    entry carries a best-effort ``safety_level`` and a ``grantable`` flag;
    delete-shaped rollback / delete legs are flagged un-grantable (with the
    refusal reason) so the operator knows a partial failure still needs a
    human. ``404`` when *op_id* declares no governed child surface (a
    non-composite op, or a composite whose children dispatch inline).
    Role: ``operator`` — the same role that creates grants.
    """
    from meho_backplane.operations.governed_subops import build_governed_subops_response

    response = await build_governed_subops_response(
        tenant_id=operator.tenant_id,
        op_id=op_id,
        connector_id_override=connector_id,
    )
    if response is None:
        raise HTTPException(
            status_code=404,
            detail={
                "message": f"no governed child-op surface registered for op {op_id!r}",
                "reason": "no_governed_subops",
                "op_id": op_id,
                "next_step": (
                    "governed-subop discovery covers composites whose children "
                    "fan out through declared manifests; a non-composite op or a "
                    "composite that dispatches children inline has none"
                ),
            },
        )
    return response


@router.get("/{descriptor_id}", response_model=OperationDescriptor)
async def get_descriptor(
    descriptor_id: uuid.UUID,
    operator: Operator = _require_admin,
) -> OperationDescriptor:
    """Inspect a single :class:`EndpointDescriptor` row by id.

    Gated on ``tenant_admin`` because ``llm_instructions`` is the
    per-op agent prompt. Returns 404 when the row doesn't exist or
    belongs to a different tenant (the two cases are deliberately
    indistinguishable; see :func:`describe_descriptor`).
    """
    descriptor = await describe_descriptor(operator, descriptor_id)
    if descriptor is None:
        raise HTTPException(status_code=404, detail=f"descriptor {descriptor_id} not found")
    return descriptor
