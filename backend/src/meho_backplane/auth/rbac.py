# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""RBAC primitive — :func:`require_role` FastAPI dependency factory.

The G0.1 RBAC surface is intentionally small: three roles
(:class:`~meho_backplane.auth.operator.TenantRole.READ_ONLY`,
:class:`~meho_backplane.auth.operator.TenantRole.OPERATOR`,
:class:`~meho_backplane.auth.operator.TenantRole.TENANT_ADMIN`), one
ordering, one dependency. Routes that require a minimum role declare
``Depends(require_role(TenantRole.OPERATOR))`` (or ``TENANT_ADMIN``);
the dependency runs after :func:`verify_jwt_and_bind` succeeds, reads
``operator.effective_tenant_role`` (a platform admin counts as
``tenant_admin`` in every tenant), and raises HTTP 403 if that role
ranks below the required minimum.

Role ordering is **explicit**, not implicit in the StrEnum. Iterating
over :class:`TenantRole` gives definition order, but that contract is
fragile — a future enum reorder, an alphabetical sort, or a docstring-
driven refactor could silently invert ranking. Pinning the order in
:data:`_ROLE_ORDER` makes the comparison rule a single auditable line.

Linearity is a v0.2 acceptance: the three roles fit a strict total
order. Future policy work (orthogonal `auditor`, ABAC, approval
workflows) will replace this primitive entirely; widening the enum
without updating :data:`_ROLE_ORDER` is caught by
:func:`require_role`'s `KeyError`-raising lookup at first call,
not silently misranked at runtime. Tests in ``test_auth_rbac.py`` pin
the ordering so a regression surfaces in CI.

The dependency factory shape (`require_role(role) -> Callable`) is the
canonical FastAPI idiom for parameterised dependencies — see
https://fastapi.tiangolo.com/tutorial/dependencies/sub-dependencies/
and `fastapi.Security` for the same pattern with scopes. Returning the
:class:`Operator` from the dependency (rather than `None`) lets routes
that opt into RBAC also receive the validated operator without
declaring `verify_jwt_and_bind` separately.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from typing import Final, cast
from uuid import UUID

import structlog
from fastapi import Depends, HTTPException, Request, status

from meho_backplane.auth.approval_sign_in import ApprovalAuth, approval_sign_in_auth
from meho_backplane.auth.operator import Operator, TenantRole, is_human_principal
from meho_backplane.middleware import verify_jwt_and_bind
from meho_backplane.settings import get_settings

__all__ = [
    "HUMAN_ADMIN_REMEDIATION",
    "HUMAN_ONLY_REST_REMEDIATION",
    "authorize_tenant_scope",
    "ensure_human_principal",
    "may_read_approvals",
    "require_approvals_access",
    "require_call_role",
    "require_human_admin",
    "require_human_principal",
    "require_role",
]

#: Linear role ordering. Index = rank; ``read_only`` is rank 0,
#: ``tenant_admin`` is rank 2. The dependency compares the actual
#: operator's rank to the required minimum's rank.
#:
#: Pinning the order here (rather than iterating the StrEnum)
#: decouples ranking from definition order in
#: :class:`~meho_backplane.auth.operator.TenantRole`. A future enum
#: reorder, alphabetical sort, or attribute-style refactor cannot
#: silently invert ranking; a deletion would surface at first call as
#: a :class:`ValueError` from :meth:`tuple.index`, which the factory
#: re-raises eagerly so a misconfigured deployment fails at import
#: rather than drifting into 500s on first authenticated request.
_ROLE_ORDER: Final[tuple[TenantRole, ...]] = (
    TenantRole.READ_ONLY,
    TenantRole.OPERATOR,
    TenantRole.TENANT_ADMIN,
)


#: The default of the ``request`` argument of the role check, for a direct
#: call outside a request. FastAPI fills the argument from its annotation.
_NO_REQUEST: Final[Request] = cast(Request, None)


def require_role(
    min_role: TenantRole, *, reads_only: bool = False
) -> Callable[[Operator], Operator]:
    """Build a FastAPI dependency that enforces a minimum tenant role.

    Returns a callable suitable for ``Depends(...)`` whose body reads
    the validated :class:`Operator` produced by
    :func:`verify_jwt_and_bind`, compares ``operator.effective_tenant_role``
    (a platform admin counts as ``tenant_admin`` in every tenant)
    against *min_role* using the linear ordering in
    :data:`_ROLE_ORDER`, and either returns the operator (route is
    authorised) or raises HTTP 403 ``insufficient_role`` (see :func:`_raise_reader_change_refusal`).

    The minimum-role rank is resolved **once at factory call time**
    rather than on every request: the lookup is a tuple search, so the
    micro-cost is negligible, but resolving early surfaces an unknown
    role (e.g. a typo in a router declaration, or a role added to the
    enum without updating :data:`_ROLE_ORDER`) as an import-time
    :class:`ValueError` instead of a per-request 500. The actual
    operator's rank is resolved per-request because the JWT contents
    vary; an unknown role on the operator side is impossible by
    construction (`verify_jwt` rejects it at 401), but the same
    `tuple.index` call will raise loudly if that invariant ever drifts.

    Usage::

        @router.post(
            "/conventions",
            dependencies=[Depends(require_role(TenantRole.TENANT_ADMIN))],
        )
        async def create_convention(...): ...

    Or, when the route handler also needs the operator instance::

        @router.get("/admin/audit")
        async def list_audit(
            operator: Operator = Depends(require_role(TenantRole.TENANT_ADMIN)),
        ) -> ...: ...

    Args:
        min_role: The minimum role an operator must hold to pass the
            dependency. ``OPERATOR`` accepts both ``OPERATOR`` and
            ``TENANT_ADMIN``; ``TENANT_ADMIN`` accepts only
            ``TENANT_ADMIN``; ``READ_ONLY`` accepts everyone (rare —
            most routes that allow read-only just don't need the gate).
        reads_only: ``True`` for a ``POST`` route that only reads (a preview).

    Returns:
        A FastAPI dependency callable. Call sites pass it to
        :func:`fastapi.Depends`.

    Raises:
        ValueError: At factory call time, if *min_role* is not in
            :data:`_ROLE_ORDER`. Indicates a missing entry in the
            ordering tuple after the enum was widened — a coding bug,
            not a runtime error.
    """
    min_rank = _ROLE_ORDER.index(min_role)

    def _checker(
        operator: Operator = Depends(verify_jwt_and_bind),
        request: Request = _NO_REQUEST,
    ) -> Operator:
        actual_rank = _ROLE_ORDER.index(operator.effective_tenant_role)
        if actual_rank < min_rank:
            # Resolve the logger per-call rather than from a module-
            # level proxy. The module-level shape interacts badly with
            # `cache_logger_on_first_use=True` (the production default
            # in `meho_backplane.logging.configure_logging`): the
            # cached BoundLogger pins a reference to the
            # `_CONFIG.default_processors` list it was built with, and
            # later `structlog.configure(...)` calls *replace* (not
            # mutate) that reference — so test fixtures that swap the
            # processor chain (`structlog.testing.capture_logs`,
            # per-test `configure` + `reset_defaults`) cannot reach
            # the orphaned reference the cached logger still holds.
            # Same precedent + rationale as
            # `meho_backplane.retrieval.embedding.EmbeddingService`
            # (see ``docs/codebase/backend.md``). Per-call cost is a
            # few microseconds; acceptable on the 403 path which is
            # not latency-critical. Originally exposed by the
            # `-n 3 --dist loadscope` flake in #738.
            #
            # Bind the structured fields explicitly rather than
            # relying on the enum's StrEnum __str__ — keeps the log
            # line shape stable if the enum representation changes.
            structlog.get_logger(__name__).warning(
                "insufficient_role",
                operator_sub=operator.sub,
                actual_role=operator.tenant_role.value,
                required_role=min_role.value,
            )
            _raise_reader_change_refusal(operator, min_role, request, reads_only=reads_only)
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="insufficient_role",
            )
        return operator

    return _checker


#: HTTP methods that only read.
_READ_METHODS: Final[frozenset[str]] = frozenset({"GET", "HEAD", "OPTIONS"})


async def require_call_role(
    request: Request,
    operator: Operator = Depends(verify_jwt_and_bind),
) -> Operator:
    """The role check of ``POST /api/v1/operations/call``.

    Every role may call; the policy gate then decides. A Reader's call that
    asks for a change is refused here already, so MEHO stores nothing and
    runs nothing: the check looks the operation up from the body
    (:func:`~meho_backplane.operations.reader_call.reader_call_refusal`) and
    answers ``403 insufficient_role`` with the sentence in ``message``. A
    Reader's read, an operation that cannot be found and a body that names
    no operation go on to the call, and the policy gate decides.
    """
    if operator.effective_tenant_role is TenantRole.READ_ONLY:
        from meho_backplane.auth.role_refusal import RoleRefusedError
        from meho_backplane.operations.reader_call import reader_call_refusal
        from meho_backplane.operations.role_floors import READER_CHANGE_CODE

        sentence = await reader_call_refusal(operator, await _json_body_or_none(request))
        if sentence is not None:
            structlog.get_logger(__name__).warning(
                "insufficient_role",
                operator_sub=operator.sub,
                actual_role=operator.tenant_role.value,
                required_role=TenantRole.OPERATOR.value,
            )
            raise RoleRefusedError(READER_CHANGE_CODE, sentence)
    return operator


async def _json_body_or_none(request: Request) -> object:
    """The JSON body of *request*, or ``None`` when the body names no operation.

    An empty body, a form body and a ``text/plain`` body that is not JSON
    name no operation: a Reader's call goes on, and the route answers it as
    it answers every caller. A body with the content type
    ``application/json`` that is not valid JSON gets ``422`` before the role
    check runs. A body that this check cannot read (its JSON is nested too
    deep for the parser) also names no operation, never a server error.
    FastAPI read the body before
    the dependencies run and the request keeps it, so this read does not
    wait on the client.
    """
    raw = await request.body()
    if not raw:
        return None
    try:
        return json.loads(raw)
    except (ValueError, RecursionError):
        return None


def _raise_reader_change_refusal(
    operator: Operator, min_role: TenantRole, request: Request | None, *, reads_only: bool
) -> None:
    """Refuse a Reader who asks for a change with the code and the sentence.

    A route that needs the ``operator`` role and does not only read
    (any method but ``GET`` / ``HEAD`` / ``OPTIONS``, and not marked
    *reads_only*) asks for a change.
    The body keeps ``detail: insufficient_role`` and adds the sentence in
    ``message`` (:class:`~meho_backplane.auth.role_refusal.RoleRefusedError`).
    Returns when the refusal is not this one.
    """
    from meho_backplane.auth.role_refusal import RoleRefusedError
    from meho_backplane.operations.role_floors import READER_CHANGE_CODE, reader_change_refusal

    is_change = (
        min_role is TenantRole.OPERATOR
        and not reads_only
        and request is not None
        and request.method.upper() not in _READ_METHODS
    )
    sentence = reader_change_refusal(operator.effective_tenant_role, is_change=is_change)
    if sentence is not None:
        raise RoleRefusedError(READER_CHANGE_CODE, sentence)


#: Rank of ``operator`` in :data:`_ROLE_ORDER`, resolved once at import.
#: The approvals plane admits ``operator``-or-higher; below that rank a
#: principal needs the orthogonal ``approver`` capability (#3243).
#: Resolving at import (rather than per-request) gives the same fail-fast
#: property :func:`require_role` gets from factory-time resolution — an
#: enum widening that misses :data:`_ROLE_ORDER` surfaces as an import-time
#: :class:`ValueError`, not a per-request 500.
_OPERATOR_RANK: Final[int] = _ROLE_ORDER.index(TenantRole.OPERATOR)


def may_read_approvals(operator: Operator) -> bool:
    """Whether *operator* passes :func:`require_approvals_access`, with no log line and no refusal.

    The console bell asks it, so that it shows a count only to a login that
    may read the approval requests.
    """
    actual_rank = _ROLE_ORDER.index(operator.effective_tenant_role)
    return actual_rank >= _OPERATOR_RANK or operator.approver


def require_approvals_access(
    operator: Operator = Depends(verify_jwt_and_bind),
) -> Operator:
    """FastAPI dependency gating the approvals plane (#3243).

    The approvals plane — ``list`` / ``show`` / ``approve`` / ``reject`` /
    ``decide`` (``/api/v1/approvals*`` except the principal-scoped
    ``/result`` read) — is reachable by a principal that is **either**:

    * ``operator``-or-higher on the linear :class:`TenantRole` lattice
      (the pre-#3243 behaviour — ``operator`` and ``tenant_admin`` keep
      approvals access unchanged), **or**
    * carries the orthogonal ``approver`` capability
      (``operator.approver``), regardless of tenant role.

    This **decouples the decide right from the dispatch right**. No role
    gives the ``approver`` flag today; roles that customers define come
    later. A principal with the ``read_only`` role and the flag would
    clear this gate yet is denied
    ``POST /api/v1/operations/call`` — dispatch stays
    ``Depends(require_role(TenantRole.OPERATOR))`` and ``read_only`` ranks
    below ``operator`` — so it can clear a four-eyes gate without holding
    execution rights. The flag never widens the linear lattice: dispatch,
    admin, and every other ``require_role``-gated surface are untouched,
    and the ``sub``-keyed self-approval refusal (#1401) still applies
    (an approver cannot approve a request it parked).

    A principal below ``operator`` **and** lacking the flag is rejected
    with HTTP 403 ``insufficient_role`` — the same wire token
    :func:`require_role` returns, so clients matching on it keep working —
    plus a structured ``insufficient_approvals_access`` log line carrying
    ``operator_sub``, ``actual_role``, and ``approver``.

    Unlike :func:`require_role` this is a plain dependency (no minimum-role
    parameter to bind), so it is used directly as
    ``Depends(require_approvals_access)`` rather than via a factory call.
    """
    if may_read_approvals(operator):
        return operator
    structlog.get_logger(__name__).warning(
        "insufficient_approvals_access",
        operator_sub=operator.sub,
        actual_role=operator.tenant_role.value,
        approver=operator.approver,
    )
    raise HTTPException(
        status_code=status.HTTP_403_FORBIDDEN,
        detail="insufficient_role",
    )


def authorize_tenant_scope(operator: Operator, requested: UUID | None) -> UUID:
    """Resolve the effective tenant for a request, authorizing a cross-tenant claim.

    Returns ``operator.tenant_id`` when *requested* is ``None`` or equals
    the operator's own tenant — the common, same-tenant path. A request
    naming a *different* tenant is the cross-tenant case. It follows the
    rules of the ``Meho-Tenant`` header
    (:func:`~meho_backplane.auth.current_tenant.select_current_tenant`):

    * A tenant in the caller's own tenant list, or the token's own tenant
      (``operator.token_tenant_id``), is refused with HTTP 403
      ``tenant_select_with_header``. The caller selects it with the
      ``Meho-Tenant`` header, so their own role there applies.
    * Any other tenant is allowed only for a platform admin
      (``operator.platform_admin``, the cross-tenant capability) who is a
      person. A machine login (agent / service / runner) never
      crosses tenants, also when its token carries the platform-admin
      claim. Everyone else gets HTTP 403
      ``cross_tenant_requires_platform_admin``.

    Tenant role governs *what* an operator may do within their tenant;
    crossing the tenant boundary is a separate, platform-level capability.
    """
    if requested is None or requested == operator.tenant_id:
        return operator.tenant_id
    log = structlog.get_logger(__name__)
    if requested == operator.token_tenant_id or any(
        entry.tenant_id == requested for entry in operator.tenants
    ):
        log.warning(
            "cross_tenant_own_tenant_denied",
            operator_sub=operator.sub,
            operator_tenant_id=str(operator.tenant_id),
            requested_tenant_id=str(requested),
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=(
                "tenant_select_with_header: you are a member of this tenant. "
                "Select it with the Meho-Tenant header, so your own role there applies."
            ),
        )
    if operator.platform_admin and is_human_principal(operator):
        return requested
    log.warning(
        "cross_tenant_denied",
        operator_sub=operator.sub,
        principal_kind=operator.principal_kind.value,
        operator_tenant_id=str(operator.tenant_id),
        requested_tenant_id=str(requested),
    )
    raise HTTPException(
        status_code=status.HTTP_403_FORBIDDEN,
        detail="cross_tenant_requires_platform_admin",
    )


#: Remediation returned when a machine principal reaches a human-only
#: governance verb over REST. Names the human path (operator console /
#: ``meho`` CLI) the way the MCP transport's
#: :data:`~meho_backplane.mcp.human_only.HUMAN_ONLY_MCP_TOOLS` messages do,
#: so REST and MCP speak one policy. Carried on the 403
#: ``detail`` behind the machine-readable ``human_principal_required:``
#: prefix, mirroring the ``self_approval_forbidden: <hint>`` shape the
#: approvals routes already return.
HUMAN_ONLY_REST_REMEDIATION: Final[str] = (
    "this is a human-only governance decision (v0.1-spec §7): a machine "
    "principal (agent / service / runner) has no path to it on any transport. "
    "Perform it as a human operator via the approvals queue in the operator "
    "console, or the meho CLI human path (e.g. `meho approvals approve "
    "<request-id>`, `meho agent grant elevate ...`, `meho agent-principal "
    "register ...`)."
)


def ensure_human_principal(
    operator: Operator, *, remediation: str = HUMAN_ONLY_REST_REMEDIATION
) -> None:
    """Refuse a machine principal on a human-only governance verb (#289).

    Transport-independent guard for the verbs that are a **human**
    decision (v0.1-spec §7): the approval decisions (approve / reject /
    decide), agent-grant create / elevate, standing-grant create / revoke
    for service principals (#4616), and agent-principal register. A
    machine principal — ``principal_kind`` in
    :data:`~meho_backplane.auth.operator.MACHINE_PRINCIPAL_KINDS` (agent /
    service / runner) — is refused with HTTP 403 and a remediation naming
    the console / CLI human path, mirroring the MCP transport's human-only
    block (:mod:`meho_backplane.mcp.human_only`). The two layers are one
    policy: an agent principal is minted ``tenant_admin`` with the REST
    audience, so this closes the transport that the MCP block alone could
    not.

    Independent of — and evaluated **before** — the role / ``approver``
    floor, so a machine token holding ``tenant_admin`` (or the ``approver``
    capability) is refused here regardless. The approver capability model
    (#3243) and the seniority self-approval rules are preserved unchanged
    for **human** principals: this gate only removes machine kinds; every
    human decision path downstream is untouched.

    ``remediation`` is the text after the ``human_principal_required:``
    prefix. A person-only route that is not an approval decision passes
    its own text (the target writes name the operations a machine login
    uses instead).
    """
    if is_human_principal(operator):
        return
    structlog.get_logger(__name__).warning(
        "non_human_principal_denied",
        operator_sub=operator.sub,
        principal_kind=operator.principal_kind.value,
    )
    raise HTTPException(
        status_code=status.HTTP_403_FORBIDDEN,
        detail=f"human_principal_required: {remediation}",
    )


#: Text after ``human_principal_required:`` when a machine login asks for
#: an admin change on a :func:`require_human_admin` route.
HUMAN_ADMIN_REMEDIATION: Final[str] = (
    "this admin change is made by a person: a machine login (agent, service "
    "or runner) may not make it, also with the tenant_admin role. Sign in as "
    "a person with the tenant_admin role in the operator console or the meho CLI."
)

#: The ``tenant_admin`` role check that :func:`require_human_admin` runs.
_TENANT_ADMIN_CHECK: Final = require_role(TenantRole.TENANT_ADMIN)


def require_human_admin(
    operator: Operator = Depends(verify_jwt_and_bind),
) -> Operator:
    """FastAPI dependency: a person with the ``tenant_admin`` role.

    The default check of an admin route that changes data. A machine login
    (agent, service or runner) gets ``403 human_principal_required`` first,
    also when its token holds ``tenant_admin``. A person below
    ``tenant_admin`` gets ``403 insufficient_role``.

    A route that machine logins must reach uses
    ``require_role(TenantRole.TENANT_ADMIN)`` instead and is named, with
    its reason, in ``backend/tests/cross/machine_admin_routes.txt``. The
    test ``tests/cross/test_admin_routes_human_only.py`` fails for an admin
    route that changes data and has neither.
    """
    ensure_human_principal(operator, remediation=HUMAN_ADMIN_REMEDIATION)
    return _TENANT_ADMIN_CHECK(operator)


def require_human_principal(
    operator: Operator = Depends(verify_jwt_and_bind),
) -> Operator:
    """FastAPI dependency form of :func:`ensure_human_principal` (#289).

    Attach to a human-only governance route as a route-decorator
    ``dependencies=[...]`` entry (or a parameter default) to reject a
    machine ``principal_kind`` before the endpoint runs, independent of the
    route's existing role / approver gate. Returns the validated
    :class:`~meho_backplane.auth.operator.Operator` so it also composes as a
    parameter dependency. ``verify_jwt_and_bind`` is request-cached, so
    pairing this with the route's role dependency verifies the JWT once.
    """
    ensure_human_principal(operator)
    return operator


def require_approval_sign_in(
    operator: Operator = Depends(verify_jwt_and_bind),
) -> ApprovalAuth:
    """FastAPI dependency: the token must be a person's token of the approval client.

    Returns the :class:`~meho_backplane.auth.approval_sign_in.ApprovalAuth`
    the route passes on to the approvals service, or raises ``401``
    ``approval_sign_in_required`` with the RFC 9470 challenge
    (:func:`~meho_backplane.auth.approval_sign_in.approval_sign_in_auth`).
    Nothing else about the sign-in is asked. Attach it after
    :func:`require_human_principal` so a machine principal still gets its
    ``403`` first. Only for approve: a reject never runs anything and needs
    no approval sign-in.
    """
    return approval_sign_in_auth(operator, get_settings())
