# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Agent invocation service + run-handle store (G11.1-T4 / #811).

This module is the orchestration layer behind the public invocation
surface (REST + MCP + CLI). It ties three pieces the sibling Tasks ship
into one durable, pollable run:

* the :class:`~meho_backplane.agent.run.AgentRun` seam (T1 #808) that runs
  the bounded tool-use loop in-process,
* the persisted :class:`~meho_backplane.agents.service.AgentDefinitionService`
  (T2 #809) the run loads its definition from, and
* the durable ``agent_run`` row + lifecycle state machine (T6 #813) that
  makes a run inspectable and pollable after the request that started it
  has returned.

Two invocation modes, one loop
==============================

A single :class:`AgentInvoker.run` call serves both shapes the issue
specifies:

* **Sync** — the call blocks until the loop finishes (or fails) and
  returns the terminal :class:`AgentRunOutcome`, *unless* a server-side
  timeout (:attr:`Settings.agent_sync_timeout_seconds`) elapses first. On
  timeout the loop keeps running in the background and the call returns a
  :class:`AgentRunOutcome` flagged ``converted_to_async`` carrying the run
  handle — a long sync run degrades cleanly to a pollable async run rather
  than holding the HTTP connection open indefinitely.
* **Async** — the call returns the run handle immediately; the loop runs
  in the background and the caller polls / streams.

Why a run-handle store
======================

The seam's :class:`~meho_backplane.agent.run.AgentRunHandle` wraps an
in-memory :class:`asyncio.Task`. A FastAPI request's task tree is torn
down when the request returns, so a fire-and-forget run launched on the
request's loop would be cancelled the moment the async-mode call returns.
The :class:`AgentInvoker`'s run store (a ``{run_id: _RunState}`` map) keeps
the background tasks on the **application** event loop, anchored by a
strong reference, so they outlive the request that created them (asyncio
only weakly references bare tasks — an unreferenced task can be GC'd
mid-flight). The store is the in-process liveness anchor;
the durable ``agent_run`` row is the source of truth for *status* and
*output*, so :meth:`AgentInvoker.poll` reads the DB row and works even for
a run whose in-memory task is gone (e.g. after a worker restart).

Tenant scoping + RBAC
=====================

The caller (REST route / MCP tool / CLI verb) authenticates the
:class:`~meho_backplane.auth.operator.Operator` and gates the surface on
the ``operator`` role before calling in. This service additionally
enforces that (a) the named definition belongs to the operator's tenant
(a cross-tenant name is a 404-shaped :class:`AgentNotFoundError`), (b) the
definition is ``enabled`` (a disabled agent is a
:class:`AgentDisabledError`), and (c) a poll / stream only resolves a run
the operator's tenant owns (cross-tenant run ids surface as
:class:`AgentRunNotFoundError`).
"""

# code-quality-allow: file-size — this is the agent-runtime orchestration
# module. The T7 #1067 composition wiring (_resolve_child_definition /
# _record_child_run) and the T8 #1087 finalizer (_finalize_child_run) reuse the
# invoker's _to_agent_definition / _finalize_run / _project_output + the module's
# _split_model_id, so they belong here; pulling them (or the pre-existing error
# classes / dataclasses) into a separate file fragments a cohesive unit or
# introduces an import cycle with no readability gain.

from __future__ import annotations

import asyncio
import contextlib
import os
import socket
import uuid
from collections.abc import AsyncGenerator, AsyncIterator, Awaitable, Callable
from dataclasses import dataclass
from datetime import datetime
from decimal import Decimal
from typing import TYPE_CHECKING, Final

import structlog
from pydantic import SecretStr
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from meho_backplane.agent.invoke import current_agent_run_id_var
from meho_backplane.agent.models import (
    agent_tier_for,
    settings_model_id,
    settings_model_resolver,
)
from meho_backplane.agent.run import (
    AgentDefinition,
    AgentRun,
    AgentRunError,
    AgentRunEvent,
    AgentRunEventKind,
    AgentRunHandle,
    AgentRunResult,
    BudgetExceededError,
    PydanticAgentRun,
    ScheduledRunNoInputError,
    UnexecutableRunbookReferenceError,
    find_runbook_instruction,
    prompt_is_effectively_empty,
)
from meho_backplane.agent.toolset import toolset_admits_runbook_execution
from meho_backplane.agents.schemas import AgentDefinitionRead
from meho_backplane.agents.service import AgentDefinitionService
from meho_backplane.auth.agent_token import get_client_credentials_token
from meho_backplane.auth.current_tenant import without_tenant_role_source
from meho_backplane.auth.delegation import (
    actor_delegation,
    delegated_operator,
    resolve_actor_sub,
)
from meho_backplane.auth.jwt import verify_jwt_for_audience
from meho_backplane.auth.machine_logins import note_machine_login
from meho_backplane.auth.operator import Operator, is_human_principal
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import AgentPrincipal, AgentRunStatus, AgentRunTrigger
from meho_backplane.db.models import AgentRun as AgentRunRow
from meho_backplane.operations import agent_run as run_lifecycle
from meho_backplane.operations import identity_budget, tenant_model_prices
from meho_backplane.operations._audit import (
    AgentRunAuditMeta,
    agent_run_audit_meta_var,
    agent_session_id_var,
    work_ref_var,
)
from meho_backplane.operations.budget_enforcement import (
    BudgetDecision,
    BudgetDecisionKind,
    EnforcementContext,
    evaluate_pre_run_budget,
)
from meho_backplane.operations.identity_budget import TokenUsage
from meho_backplane.session_store.hosted_runs import (
    RunEventLog,
    add_run_session,
    end_run_session,
)
from meho_backplane.settings import Settings, get_settings

if TYPE_CHECKING:
    from pydantic_ai.models import Model

__all__ = [
    "RUN_INPUT_MAX_CHARS",
    "AgentDisabledError",
    "AgentInvocationError",
    "AgentInvoker",
    "AgentNotFoundError",
    "AgentNotOwnedError",
    "AgentRevokedError",
    "AgentRunNotFoundError",
    "AgentRunOutcome",
    "AgentRunStatusView",
    "AgentRunSummary",
    "BudgetExceededError",
    "ScheduledRunNoInputError",
    "get_agent_invoker",
    "reset_agent_invoker_for_testing",
    "run_output_visible_to",
]

_log = structlog.get_logger(__name__)

#: Upper bound on a direct run's ``input`` text, in characters. The REST
#: body model, the MCP tool schema and the Go CLI all name this one number,
#: so a caller sees the same limit on every front. It is the same size as
#: the knowledge-base and memory body caps (``64 * 1024``); real run inputs
#: are a few sentences, so the bound stops no normal use.
RUN_INPUT_MAX_CHARS: Final[int] = 64 * 1024


class AgentInvocationError(Exception):
    """Base class for invocation-surface failures."""


class AgentNotFoundError(AgentInvocationError):
    """No enabled definition named *name* exists in the operator's tenant.

    Raised before any run is created. The boundary maps it to 404 — a
    cross-tenant probe lands here too (the definition lookup is
    tenant-scoped), so existence is not leaked across tenants.
    """

    def __init__(self, name: str) -> None:
        self.name = name
        super().__init__(f"no agent definition {name!r} in this tenant")


class AgentDisabledError(AgentInvocationError):
    """The named definition exists but is ``enabled=False``.

    A disabled agent must not run; the boundary maps this to 409. Distinct
    from :class:`AgentNotFoundError` so an operator who owns the definition
    gets an actionable message ("enable it first") rather than a misleading
    404.
    """

    def __init__(self, name: str, message: str | None = None) -> None:
        self.name = name
        super().__init__(message or f"agent definition {name!r} is disabled")


class AgentRevokedError(AgentDisabledError):
    """The definition's agent login (its agent principal) is revoked.

    Revoking an agent principal is its kill switch: no new run starts for
    the definitions that act as that agent, also when a person starts the
    run. A subclass of :class:`AgentDisabledError`, so every boundary
    answers it like a disabled agent (409 ``agent_disabled``).
    """

    def __init__(self, name: str) -> None:
        super().__init__(name, f"agent definition {name!r} cannot run: its agent login is revoked")


class AgentNotOwnedError(AgentInvocationError):
    """A machine login asked to run a definition that is not its own.

    A machine login (an agent or a service account) starts only the
    definitions whose ``identity_ref`` names its own Keycloak client. A
    person may start any definition of the tenant.
    The boundary maps this to 403 (``agent_not_owned``); the scheduled path
    refuses the same case before it creates a run.
    """

    def __init__(self, name: str, *, client_id: str | None, identity_ref: str) -> None:
        self.name = name
        super().__init__(
            f"run rejected: agent credentials for {client_id!r} "
            f"do not own definition {name!r} (identity_ref={identity_ref!r})"
        )


class AgentRunNotFoundError(AgentInvocationError):
    """No ``agent_run`` row for *run_id* in the operator's tenant.

    Raised by :meth:`AgentInvoker.poll` / :meth:`AgentInvoker.stream_events`
    for an unknown or cross-tenant run id. The boundary maps it to 404.
    """

    def __init__(self, run_id: uuid.UUID) -> None:
        self.run_id = run_id
        super().__init__(f"no agent run {run_id} in this tenant")


@dataclass(frozen=True, slots=True)
class AgentRunStatusView:
    """A poll-time view of a run's durable state, read from the DB row.

    Mirrors the inspectable columns of :class:`~meho_backplane.db.models.AgentRun`
    the poll surface exposes. ``output`` / ``error`` are populated only once
    the run reaches a terminal state.
    """

    run_id: uuid.UUID
    status: AgentRunStatus
    turns: int
    provider: str | None
    model: str | None
    output: dict[str, object] | None
    error: str | None
    #: Soft-FK to the ``agent_definition`` row that produced this run
    #: (``None`` for an ad-hoc run with no definition). The run's agent
    #: identity back-link, carried so every read face can answer "which
    #: agent did this" (#2472).
    agent_definition_id: uuid.UUID | None = None
    #: The producing definition's name, resolved read-time from
    #: :attr:`agent_definition_id`. ``None`` for an ad-hoc run and for a
    #: dangling soft-FK (the definition was deleted after the run).
    agent_name: str | None = None
    #: Who the run acts for: the person who started a direct run, or the
    #: agent's own principal on a scheduled run (#4237).
    identity_sub: str | None = None
    #: The agent that acts for :attr:`identity_sub` on a direct run (the
    #: definition's ``identity_ref``). ``None`` when the agent is itself
    #: the subject (a scheduled run) and on rows written before #4237.
    identity_act: str | None = None
    #: Token counts of a succeeded run (#5853). ``input_tokens`` is the
    #: uncached input; the cached input is in the two cache counts.
    #: ``None`` while the run is not succeeded, and on older rows.
    input_tokens: int | None = None
    output_tokens: int | None = None
    cache_read_tokens: int | None = None
    cache_write_tokens: int | None = None


@dataclass(frozen=True, slots=True)
class AgentRunSummary:
    """A list-row view of a run, read from the durable ``agent_run`` row.

    The projection the agent-run list surface (work_ref I3-T2 #1662)
    returns per row: identity, lifecycle state, the resolved model
    coordinates, timestamps, and the ``work_ref`` change-ticket
    reference the list filters on. The full ``output`` blob is *not*
    carried -- the list is a scannable index; a caller wanting the
    result polls :meth:`AgentInvoker.poll` for the specific run.
    """

    run_id: uuid.UUID
    status: AgentRunStatus
    trigger: str
    model_tier: str
    provider: str | None
    model: str | None
    turns: int
    work_ref: str | None
    created_at: datetime
    started_at: datetime | None
    ended_at: datetime | None
    #: Soft-FK to the ``agent_definition`` row that produced this run
    #: (``None`` for an ad-hoc run). The scannable agent back-link the
    #: run list surfaces render + filter on (#2472).
    agent_definition_id: uuid.UUID | None = None
    #: The producing definition's name, resolved read-time from
    #: :attr:`agent_definition_id`. ``None`` for an ad-hoc run and for a
    #: dangling soft-FK (the definition was deleted after the run).
    agent_name: str | None = None
    #: Who the run acts for: the person who started a direct run, or the
    #: agent's own principal on a scheduled run (#4237).
    identity_sub: str | None = None
    #: The agent that acts for :attr:`identity_sub` on a direct run (the
    #: definition's ``identity_ref``). ``None`` when the agent is itself
    #: the subject (a scheduled run) and on rows written before #4237.
    identity_act: str | None = None


@dataclass(frozen=True, slots=True)
class AgentRunOutcome:
    """The result of an :meth:`AgentInvoker.run` call.

    ``run_id`` is always the durable run handle. ``status`` is the run's
    state at the moment the call returns: a terminal state for a completed
    sync run, or :attr:`AgentRunStatus.RUNNING` for an async run (or a sync
    run that exceeded the server-side timeout and converted to async).
    ``output`` / ``error`` are set only for a terminal sync outcome.
    ``converted_to_async`` is ``True`` when a sync call timed out and handed
    back the still-running handle — the caller renders it as a 202-shaped
    response so the operator knows to poll.
    """

    run_id: uuid.UUID
    status: AgentRunStatus
    output: dict[str, object] | None = None
    error: str | None = None
    converted_to_async: bool = False


@dataclass(slots=True)
class _RunState:
    """In-process liveness anchor for one background run.

    Holds a strong reference to the loop's :class:`asyncio.Task` so it is
    not garbage-collected mid-flight (asyncio keeps only a weak reference to
    a bare task). The store evicts the entry on completion via the task's
    done-callback so a long-lived worker does not accumulate finished runs.
    """

    task: asyncio.Task[None]
    operator_sub: str
    tenant_id: uuid.UUID


#: Provider id parsed from a ``"<provider>:<model>"`` model id. The G11.1
#: initiative resolves the logical model tier to this concrete pair through
#: the settings default; the multi-provider resolver is G11.5.
_DEFAULT_PROVIDER: Final[str] = "anthropic"


#: The error of a streamed run whose stream stopped before the run ended.
_STREAM_STOPPED_TEXT: Final[str] = (
    "cancelled: the event stream closed before the run ended (the client went away)"
)


def _lease_owner() -> str:
    """Compute a stable per-process identifier for the run's ``lease_owner``.

    ``"<hostname>:<pid>"`` -- the same shape
    :func:`meho_backplane.events.drain._claimer_identity` uses for the
    outbox-drain claimer. Visible from PG diagnostics, no PII, no secret
    material; an operator chasing a reaped run can map the
    ``prior_lease_owner`` the reaper records straight back to the pod /
    process whose worker died.
    """
    return f"{socket.gethostname()}:{os.getpid()}"


async def _heartbeat_loop(
    run_id: uuid.UUID,
    owner: str,
    on_lease_lost: Callable[[], None] | None = None,
) -> None:
    """Extend *run_id*'s lease on a cadence until cancelled or the lease is lost.

    Wiring the lease lifecycle into the fire path (#1501) closes the
    G11.3-T4 #825 gap: :func:`run_lifecycle.claim_lease` stamps the lease
    at run-start, but without a heartbeat the lease expires under any run
    that outlives one TTL window and the reaper would reclaim a perfectly
    healthy worker. This sidecar bumps ``lease_expires_at`` forward every
    ``ttl_seconds / 2`` so a live worker keeps its lease, while a worker
    that has died (its event loop gone) stops heartbeating and the reaper
    reclaims the run after the TTL lapses.

    Each heartbeat opens its own short-lived committed transaction -- the
    conditional ``UPDATE`` in :func:`run_lifecycle.heartbeat` is atomic, so
    no longer-held session is needed. A :class:`run_lifecycle.LeaseLostError`
    means the reaper (or an operator cancel) already took the run over: the
    loop logs and returns so it stops touching a row it no longer owns.
    :class:`asyncio.CancelledError` (the run finished, the sidecar is being
    torn down) propagates verbatim.

    *on_lease_lost* is called when the lease is lost, so a run that was
    cancelled on another worker stops making model and tool calls.
    """
    settings = get_settings()
    ttl_seconds = settings.agent_run_lease_ttl_seconds
    # Heartbeat at half the TTL so a single missed beat (a transient DB
    # blip, a short GC pause) still leaves one full window of slack before
    # the reaper reclaims -- the same two-window margin the reaper's
    # default tick/TTL pairing documents.
    interval = max(1.0, ttl_seconds / 2.0)
    sessionmaker = get_sessionmaker()
    while True:
        await asyncio.sleep(interval)
        try:
            async with sessionmaker() as session:
                await run_lifecycle.heartbeat(
                    session,
                    run_id=run_id,
                    owner=owner,
                    ttl_seconds=ttl_seconds,
                )
                await session.commit()
        except run_lifecycle.LeaseLostError:
            # The reaper reclaimed the row or an operator cancelled it
            # out from under us. Stop heartbeating -- the run is no
            # longer ours to keep alive.
            _log.info("agent_run_lease_lost", run_id=str(run_id), owner=owner)
            if on_lease_lost is not None:
                on_lease_lost()
            return


class _LeaseHeartbeat:
    """The heartbeat sidecar of a run, tied to the task that runs the loop.

    Started inside the loop's task. When the lease is lost (the run was
    cancelled on another worker), it cancels that task, so the loop makes
    no more model or tool calls. :meth:`settle` is called once the loop has
    ended, so a lost lease does not cancel the task while the run is closed.
    """

    def __init__(self, run_id: uuid.UUID, owner: str) -> None:
        self._loop_task = asyncio.current_task()
        self._active = True
        self._task = asyncio.create_task(
            _heartbeat_loop(run_id, owner, self._stop_loop),
            name=f"agent-heartbeat-{run_id}",
        )

    def _stop_loop(self) -> None:
        if self._active and self._loop_task is not None:
            self._loop_task.cancel()

    def settle(self) -> None:
        self._active = False

    async def close(self) -> None:
        """Stop the sidecar and wait for it, so no stray task warning shows at GC."""
        self._active = False
        self._task.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await self._task


def _log_decision(
    decision: BudgetDecision,
    *,
    operator: Operator,
    agent: str,
) -> None:
    """Emit one structured log line per pre-execution budget decision.

    Three log shapes so an operator's ``grep`` / Loki query distinguishes
    them at a glance:

    * ``agent_run_refused_*`` -- already emitted by the enforcement
      service itself (kill switch + cap-breach paths); this function
      adds nothing in the REFUSE branch.
    * ``agent_run_tier_downgraded`` / ``agent_run_threshold_no_cheaper_tier``
      -- already emitted by the enforcement service.
    * ``agent_run_budget_allowed`` -- the no-op happy-path line this
      function emits when nothing fired, gated to ``debug`` so the
      hot path stays quiet by default.

    Centralising the post-decision logging here (rather than threading
    it through every invocation entry point) keeps the audit trail
    consistent across :meth:`AgentInvoker.run` /
    :meth:`AgentInvoker.run_scheduled` /
    :meth:`AgentInvoker.stream_events`.
    """
    if decision.kind is BudgetDecisionKind.ALLOW and not decision.downgraded:
        _log.debug(
            "agent_run_budget_allowed",
            agent=agent,
            operator_sub=operator.sub,
            tenant_id=str(operator.tenant_id),
            tier=decision.tier.value if decision.tier is not None else None,
        )


#: The error class of a scheduled run MEHO does not start (see :func:`_stored_policy_not_readable`).
SCHEDULED_RUN_POLICY_NOT_READABLE: Final = "policy_not_readable"
_NOT_READABLE_RUN_TEXT: Final = (
    "a stored policy part cannot be read, so MEHO started no scheduled run; the next "
    "scheduled start runs once a Platform Admin has stored a readable policy"
)


async def _stored_policy_not_readable(operator: Operator) -> bool:
    """True when a stored policy part of the tenant of *operator* cannot be read."""
    from meho_backplane.operations.approval_queue import load_approve_policy

    return bool((await load_approve_policy(operator.tenant_id)).not_readable_in())


def _unexecutable_runbook_instruction(
    definition: AgentDefinition,
    inputs: str,
) -> str | None:
    """Return the runbook reference that makes this run unexecutable, or ``None``.

    The #2077 run-start guard predicate: when the definition's system prompt
    or the run's *inputs* instructs the agent to execute a runbook
    (:func:`~meho_backplane.agent.run.find_runbook_instruction`) **and** the
    definition's toolset resolves no runbook-execution tool
    (:func:`~meho_backplane.agent.toolset.toolset_admits_runbook_execution` —
    today the agent meta-tool catalog contains none), the run can never
    satisfy its instruction: the observed failure mode is a zero-tool-call
    loop that reports ``succeeded`` with a hallucinated explanation.

    Returns the referenced slug (``""`` when the instruction names no
    specific runbook) so the refusal can name it, or ``None`` when the run
    may proceed.
    """
    instruction = find_runbook_instruction(definition.system_prompt, inputs)
    if instruction is None:
        return None
    if toolset_admits_runbook_execution(definition.toolset):
        return None
    return instruction


def _handle_usages(handle: AgentRunHandle | None) -> tuple[TokenUsage, ...]:
    """The usage of the requests a started run has finished (empty before it started)."""
    return tuple(handle.request_usages) if handle is not None else ()


def _record_cost(row: AgentRunRow, cost: Decimal | None) -> None:
    """Record *cost* on a row that has none; a cancelled run with no model calls gets zero.

    The spend cap counts a cancelled row with no cost as a run in progress
    (see :func:`~meho_backplane.operations.budget_enforcement.count_in_flight_runs`),
    so every cancelled row gets a cost once its charge is saved.
    """
    if row.cost is not None:
        return
    if cost is not None:
        row.cost = cost
    elif row.status == AgentRunStatus.CANCELLED:
        row.cost = Decimal(0)


async def _finish_despite_cancel(work: Awaitable[None]) -> None:
    """Run the final accounting of a run to its end, also when the caller is cancelled.

    The accounting runs in its own task and commits once. A cancel of the
    caller (an operator cancel on this worker, a shutdown) does not stop it:
    the caller waits until it has ended and then raises
    :class:`asyncio.CancelledError`.
    """
    task = asyncio.ensure_future(work)
    cancelled = False
    while not task.done():
        try:
            await asyncio.shield(task)
        except asyncio.CancelledError:
            cancelled = True
    task.result()
    if cancelled:
        raise asyncio.CancelledError


def _split_model_id(model_id: str) -> tuple[str, str]:
    """Split ``"anthropic:claude-..."`` into ``(provider, model)``.

    A model id without a ``":"`` separator falls back to the default
    provider with the whole string as the model name, so an operator who
    pins a bare model id does not break the run record.
    """
    provider, sep, model = model_id.partition(":")
    if not sep:
        return _DEFAULT_PROVIDER, model_id
    return provider, model


def _full_model_id(provider: str | None, model: str | None) -> str | None:
    """Rebuild the provider-prefixed model id from a split ``(provider, model)``.

    The inverse of :func:`_split_model_id`. The
    :class:`~meho_backplane.db.models.AgentRun` row stores the two
    pieces separately (``provider``, ``model``); the
    :data:`~meho_backplane.operations.identity_budget.MODEL_PRICING`
    table keys on the rejoined ``provider:model`` form that
    :attr:`Settings.agent_default_model` emits. ``None`` either side
    surfaces as ``None`` so the cost lookup falls through to the
    *"unknown model -> Decimal(0)"* branch.
    """
    if provider is None or model is None:
        return None
    return f"{provider}:{model}"


class AgentInvoker:
    """Drives agent runs and tracks their durable, pollable state.

    Stateless beyond the injected seam + the process-wide
    :class:`_RunStore`; instantiate once (the module singleton via
    :func:`get_agent_invoker`) and call freely. Tests inject a
    deterministic :class:`~meho_backplane.agent.run.AgentRun` (a
    :class:`~meho_backplane.agent.run.PydanticAgentRun` over a
    ``FunctionModel``) so no real LLM is hit.
    """

    def __init__(self, *, runtime: AgentRun | None = None) -> None:
        # The default runtime wires agent-invokes-agent composition (G11.1-T7
        # #1067): the live surface owns the tenant-scoped child resolver + the
        # child-run recorder, so a run started here can invoke another agent. The
        # finalizer (G11.1-T8 #1087) closes each recorded child row to its
        # terminal state, so an invoked child reaches ``succeeded`` / ``failed``
        # rather than staying stuck ``running``. The model resolver (#5850)
        # sends every run to the backend AGENT_MODEL_BACKEND names. An
        # injected runtime (tests) controls its own wiring.
        self._runtime: AgentRun = (
            runtime
            if runtime is not None
            else PydanticAgentRun(
                model_resolver=settings_model_resolver(),
                child_agent_resolver=_resolve_child_definition,
                child_run_recorder=_record_child_run,
                child_run_finalizer=_finalize_child_run,
            )
        )
        self._store: dict[uuid.UUID, _RunState] = {}

    # -- definition resolution -------------------------------------------

    async def _load_definition(
        self,
        operator: Operator,
        name: str,
    ) -> AgentDefinitionRead:
        """Load an enabled definition for the operator's tenant or raise.

        A machine login (an agent or a service account) gets only its own
        definition: the one whose ``identity_ref`` is the login's client id
        (``agent:<name>``, the ``azp`` claim of its token). A definition
        whose agent login is revoked does not run for anyone. Every direct
        path (run, the event stream) and the scheduled path load through
        here, so the checks are the same on all of them.
        """
        service = AgentDefinitionService()
        entry = await service.get(operator.tenant_id, name)
        if entry is None:
            raise AgentNotFoundError(name)
        if not entry.enabled:
            raise AgentDisabledError(name)
        if not is_human_principal(operator) and entry.identity_ref != operator.client_id:
            raise AgentNotOwnedError(
                name, client_id=operator.client_id, identity_ref=entry.identity_ref
            )
        if await _agent_login_revoked(operator.tenant_id, entry.identity_ref):
            raise AgentRevokedError(name)
        return entry

    async def ensure_runnable(self, operator: Operator, name: str) -> None:
        """Validate the named agent is runnable for the tenant, run nothing.

        The SSE events route calls this *before* opening the stream so a
        not-found / disabled / budget-refused error surfaces as a clean
        HTTP status rather than a torn ``text/event-stream`` connection
        (which an ``EventSource`` client would auto-reconnect into a
        hot loop). The budget gate runs here too (G11.5-T6 #1080) for
        the same reason; the SSE generator's own re-check inside
        :meth:`stream_events` is the source of truth for the resolved
        tier the loop actually runs against, but the pre-stream call
        gives the boundary a clean 4xx path.

        Raises:
            AgentNotFoundError: no such definition in the tenant.
            AgentDisabledError: the definition is disabled.
            BudgetExceededError: the per-identity / per-tenant /
                global pre-execution budget gate refused this run.
        """
        entry = await self._load_definition(operator, name)
        definition = self._to_agent_definition(entry)
        # Discard the (possibly degraded) return value here: the gate
        # is re-evaluated inside :meth:`stream_events` once the
        # generator is actually entered, and that re-evaluation is
        # the canonical one (it's the gate whose result the loop
        # runs against). The pre-stream call just trips a 4xx ahead
        # of the StreamingResponse.
        await self._enforce_pre_run_budget(operator, definition)

    async def _enforce_pre_run_budget(
        self,
        operator: Operator,
        definition: AgentDefinition,
    ) -> AgentDefinition:
        """Run the G11.5-T6 pre-execution budget gate; return the (maybe degraded) definition.

        Calls
        :func:`~meho_backplane.operations.budget_enforcement.evaluate_pre_run_budget`
        against the operator's tenant + sub, with the definition's
        :attr:`AgentDefinition.tier` as the requested tier. On
        :attr:`BudgetDecisionKind.REFUSE` raises
        :class:`BudgetExceededError` (which the public surface
        propagates as a 4xx / MCP elicitation refusal / terminal
        ``ERROR`` SSE event); on :attr:`BudgetDecisionKind.ALLOW`
        returns either the unchanged definition or a frozen-model
        copy with ``tier`` replaced by the one-rung-cheaper tier the
        policy picked (the runtime then resolves against that tier
        via :class:`~meho_backplane.agent.run.PydanticAgentRun`'s
        normal resolver path).

        The check uses a short-lived session because the consumption
        service is read-only here and the gate must commit no rows
        (so a refused run leaves no DB footprint per the
        :class:`BudgetExceededError` contract).
        """
        settings = get_settings()
        context = EnforcementContext.from_settings(settings)
        sessionmaker = get_sessionmaker()
        async with sessionmaker() as session:
            decision = await evaluate_pre_run_budget(
                session,
                tenant_id=operator.tenant_id,
                principal_sub=operator.sub,
                requested_tier=definition.tier,
                context=context,
            )
        _log_decision(decision, operator=operator, agent=definition.name)
        if decision.kind is BudgetDecisionKind.REFUSE:
            raise BudgetExceededError(decision.reason)
        if decision.downgraded and decision.tier is not None:
            # The definition is frozen (Pydantic ConfigDict(frozen=True)),
            # so the tier swap goes through ``model_copy`` rather than
            # in-place mutation — keeps the original value object
            # untouched for any concurrent reader and matches the
            # frozen-data convention.
            return definition.model_copy(update={"tier": decision.tier})
        return definition

    @staticmethod
    def _to_agent_definition(entry: AgentDefinitionRead) -> AgentDefinition:
        """Map a persisted definition row onto the seam's value object.

        The persisted ``output_schema`` (a JSON Schema dict) is *not* mapped
        onto the seam's ``output_type`` (a Pydantic class): synthesising a
        runtime model from JSON Schema is the seam's contract, not this
        surface's, so a run with a stored output schema returns its loop's
        free-text answer in v0.2 (recorded as ``{"text": ...}``). The
        toolset spec passes through verbatim — the T3 resolver intersects it
        with the operator's permissions at run time.

        ``tier`` comes from ``entry.model_tier`` through
        :func:`~meho_backplane.agent.models.agent_tier_for` (#5850):
        ``fast`` -> ``triage``, ``standard`` -> ``summarize``, ``deep`` ->
        ``investigate``. With a tier set, the live runtime builds the
        model through its resolver, and the budget gate can step the
        tier down.
        """
        return AgentDefinition(
            name=entry.name,
            system_prompt=entry.system_prompt,
            request_limit=entry.turn_budget,
            toolset=entry.toolset,
            tier=agent_tier_for(entry.model_tier),
        )

    def _choose_model(
        self,
        definition: AgentDefinition,
        operator: Operator,
    ) -> tuple[Model | None, str, str]:
        """Return ``(model, provider, model name)`` for one run (#5850).

        The names go on the run row and on the audit rows of the run's
        tool calls, so they name the model that answers. When no model
        can be built (for example a missing key), the model is ``None``
        and the names come from ``AGENT_MODEL_BACKEND``. The run then
        tries to build the model again when it starts, fails with the
        same error, and its row records that error.
        """
        try:
            choice = self._runtime.choose_model(definition, operator)
        except AgentRunError:
            provider, model_name = _split_model_id(settings_model_id())
            return None, provider, model_name
        return choice.model, choice.provider, choice.name

    # -- run creation -----------------------------------------------------

    async def _create_run_row(
        self,
        operator: Operator,
        entry: AgentDefinitionRead,
        *,
        provider: str,
        model: str,
        trigger: AgentRunTrigger = AgentRunTrigger.DIRECT,
        identity_act: str | None = None,
    ) -> tuple[uuid.UUID, str]:
        """Insert a ``pending`` run row, claim a lease, go ``running``, commit.

        Done in its own committed transaction *before* the loop starts so
        the run is pollable the instant :meth:`run` returns a handle — even
        in async mode where the background task has not made progress yet.
        Returns ``(run_id, lease_owner)``: the run id is the durable handle
        + audit-lineage key; the lease owner is the per-process stamp the
        heartbeat sidecar reuses so its conditional ``UPDATE`` matches the
        row this worker claimed. A human-initiated :meth:`run` records
        ``DIRECT``; an autonomous :meth:`run_scheduled` records
        ``SCHEDULED``.

        *identity_act* is the agent that acts for the person on a direct
        run (the definition's ``identity_ref``). It is ``None`` on a
        scheduled run, where the agent is itself the subject. The run row
        records it so the run's read views show who acted for whom (#4237).

        The lease is stamped (#1501 / G11.3-T4 #825) in the *same*
        transaction as the ``pending`` -> ``running`` transition, so a
        committed run is never ``running`` without a lease: the reaper's
        claim query (``status='running' AND lease_expires_at < now()``)
        can therefore reclaim this run once its lease lapses, instead of
        the row staying stuck ``running`` forever. The in-flight policy
        is left at the row default (``fail_into_audit``) -- a direct /
        scheduled run has no firing-trigger row to snapshot, and
        ``fail_into_audit`` is the conservative reclaim outcome the
        reaper applies.

        work_ref I3-T2 (#1662): the run's external change-ticket
        reference is read here off the shared
        :data:`~meho_backplane.operations._audit.work_ref_var` ContextVar
        -- the same boundary every transport (REST / MCP / scheduler)
        binds it on, so all three call sites (:meth:`run`,
        :meth:`stream_events`, :meth:`_launch_scheduled_run`) inherit it
        without per-caller plumbing. ``None`` when no ticket is bound;
        set-at-create-only on the row.
        """
        owner = _lease_owner()
        sessionmaker = get_sessionmaker()
        async with sessionmaker() as session:
            # Reserve the run's request under the per-person lock: the check
            # counts the runs in progress, and this run's row commits in the
            # same transaction, so the next start counts it.
            decision = await evaluate_pre_run_budget(
                session,
                tenant_id=operator.tenant_id,
                principal_sub=operator.sub,
                requested_tier=None,
                context=EnforcementContext.from_settings(get_settings()),
                reserve_slot=True,
            )
            if decision.kind is BudgetDecisionKind.REFUSE:
                raise BudgetExceededError(decision.reason)
            row = await run_lifecycle.create_run(
                session,
                tenant_id=operator.tenant_id,
                identity_sub=operator.sub,
                identity_act=identity_act,
                trigger=trigger,
                model_tier=entry.model_tier,
                agent_definition_id=entry.id,
                work_ref=work_ref_var.get(),
            )
            await run_lifecycle.start_run(session, row, provider=provider, model=model)
            await run_lifecycle.claim_lease(
                session,
                row,
                owner=owner,
                ttl_seconds=get_settings().agent_run_lease_ttl_seconds,
            )
            run_id = row.id
            add_run_session(
                session,
                run_id=run_id,
                tenant_id=operator.tenant_id,
                started_by=operator.sub,
                agent_name=entry.name,
            )
            await session.commit()
        return run_id, owner

    @staticmethod
    async def _finalize_run(
        run_id: uuid.UUID,
        *,
        output: dict[str, object] | None,
        error: str | None,
        usage: TokenUsage | None = None,
        turns: int | None = None,
        request_usages: tuple[TokenUsage, ...] = (),
        charge: bool = True,
        cancel_reason: str | None = None,
    ) -> None:
        """Record a run's terminal state on its durable row, committed.

        Loads the row fresh (the create transaction is long closed), then
        applies ``succeed_run`` or ``fail_run`` through the lifecycle
        state-machine guard. A row already in a terminal state (e.g. an
        operator cancelled it mid-flight) is left untouched —
        :class:`~meho_backplane.operations.agent_run.IllegalTransitionError`
        is swallowed because the cancel already wrote the terminal state.

        *turns* is the loop's model-request turn total (#2743). It is
        threaded to ``succeed_run`` so a succeeded run's durable row
        carries the count every read surface reports; the failure path
        ignores it, so a run that never reached the model (the #2644
        model-init-failure class) keeps ``turns == 0``. ``None`` (the
        non-success callers: refusals, child finalize) leaves the column
        untouched.

        When the run made priced model calls (*usage* on the success path,
        *request_usages* on every path), the function also:

        1. Rebuilds the provider-prefixed model id from the row's
           ``provider`` + ``model`` columns (the inverse of
           :func:`_split_model_id`) so the
           :data:`~meho_backplane.operations.identity_budget.MODEL_PRICING`
           lookup hits.
        2. For a model not in ``MODEL_PRICING``, reads the tenant's own
           price for it, if a tenant admin set one (#5853,
           :mod:`~meho_backplane.operations.tenant_model_prices`).
        3. Computes the run's USD cost via
           :func:`~meho_backplane.operations.identity_budget.compute_run_cost`,
           one request of *request_usages* at a time, so a per-request
           price (Haiku 5.5's long-prompt rate) lands on the right
           request. A runtime that reports no per-request usage gets
           *usage* priced as one request.
        4. Stamps that cost on the ``agent_run`` row through the lifecycle
           ``succeed_run`` / ``fail_run`` helper; the success path also
           stores the token counts.
        5. Applies one increment per active budget bucket (daily +
           weekly + monthly) for the principal via
           :func:`~meho_backplane.operations.identity_budget.apply_consumption`.

        The two writes (the terminal transition and ``apply_consumption``)
        share the same :class:`AsyncSession` and the same commit. A run that
        failed is charged for the calls it made, the same as a run that
        succeeded. When the row is already terminal (an operator cancelled
        it), the transition is skipped and the charge is still applied.

        *charge* ``False`` (a child run, #5853) stores the token counts of
        *usage* and skips steps 1-3 and 5: no cost and no spend-limit
        increment, because the parent run already pays for these tokens.

        *cancel_reason* ends the run ``cancelled`` with that text as its
        error, for a run that stopped before it ended (its stream client
        went away). The calls it made are charged the same way.
        """
        usages = request_usages or ((usage,) if usage is not None else ())
        sessionmaker = get_sessionmaker()
        async with sessionmaker() as session:
            row = await run_lifecycle.get_run(session, run_id)
            if row is None:  # pragma: no cover - row created moments earlier
                return
            tenant_id, principal_sub = row.tenant_id, row.identity_sub
            cost: Decimal | None = None
            if usages and charge:
                tenant_price = await tenant_model_prices.price_for_model(
                    session, row.tenant_id, row.provider, row.model
                )
                cost = identity_budget.compute_run_cost(
                    usages, _full_model_id(row.provider, row.model), fallback=tenant_price
                )
            try:
                if cancel_reason is not None:
                    row.error = cancel_reason
                    await run_lifecycle.transition(session, row, AgentRunStatus.CANCELLED)
                    await end_run_session(
                        session, run_id=row.id, outcome=AgentRunStatus.CANCELLED.value
                    )
                    _record_cost(row, cost)
                elif error is not None:
                    await run_lifecycle.fail_run(session, row, error=error, cost=cost)
                else:
                    await run_lifecycle.succeed_run(
                        session, row, output=output or {}, cost=cost, turns=turns, usage=usage
                    )
            except run_lifecycle.IllegalTransitionError:
                # An operator cancelled the run: keep its status, record the cost.
                await session.rollback()
                row = await run_lifecycle.get_run(session, run_id)
                if row is not None:
                    _record_cost(row, cost)
            if cost is not None:
                await identity_budget.apply_consumption(
                    session,
                    tenant_id=tenant_id,
                    principal_sub=principal_sub,
                    tokens=usage.total_tokens
                    if usage is not None
                    else sum(u.total_tokens for u in usages),
                    cost=cost,
                )
            await session.commit()

    @staticmethod
    async def _charge_cancelled_run(
        run_id: uuid.UUID,
        *,
        request_usages: tuple[TokenUsage, ...],
    ) -> None:
        """Charge a cancelled run for the model calls it made, leaving its status alone.

        The cancel already wrote the terminal row. A run that is cancelled
        by a worker shutdown is not terminal; its row is left to the reaper.
        """
        sessionmaker = get_sessionmaker()
        async with sessionmaker() as session:
            row = await run_lifecycle.get_run(session, run_id)
            if row is None:  # pragma: no cover - row created moments earlier
                return
            cost: Decimal | None = None
            if request_usages:
                tenant_price = await tenant_model_prices.price_for_model(
                    session, row.tenant_id, row.provider, row.model
                )
                cost = identity_budget.compute_run_cost(
                    request_usages,
                    _full_model_id(row.provider, row.model),
                    fallback=tenant_price,
                )
            _record_cost(row, cost)
            if cost is not None:
                await identity_budget.apply_consumption(
                    session,
                    tenant_id=row.tenant_id,
                    principal_sub=row.identity_sub,
                    tokens=sum(u.total_tokens for u in request_usages),
                    cost=cost,
                )
            await session.commit()

    async def _record_loop_failure(
        self,
        run_id: uuid.UUID,
        exc: Exception,
        events: RunEventLog,
        handle: AgentRunHandle | None,
    ) -> None:
        """Save the ``error`` event of a failed background run, then record the failure."""
        if not isinstance(exc, AgentRunError):
            _log.warning("agent_invoke_unexpected_failure", run_id=str(run_id), error=str(exc))
        await events.save("error", {"error": str(exc)})
        await _finish_despite_cancel(
            self._finalize_run(
                run_id,
                output=None,
                error=str(exc),
                request_usages=_handle_usages(handle),
            )
        )

    async def _finalize_success(self, run_id: uuid.UUID, result: AgentRunResult) -> None:
        """Record the output of a run that succeeded and charge its calls."""
        usage = TokenUsage(
            input_tokens=result.input_tokens,
            output_tokens=result.output_tokens,
            cache_read_tokens=result.cache_read_tokens,
            cache_write_tokens=result.cache_write_tokens,
        )
        await self._finalize_run(
            run_id,
            output=_project_output(result.output),
            error=None,
            usage=usage,
            turns=result.request_count,
            request_usages=result.request_usages,
        )

    async def _run_loop_to_completion(
        self,
        run_id: uuid.UUID,
        definition: AgentDefinition,
        operator: Operator,
        inputs: str,
        *,
        meta: AgentRunAuditMeta,
        lease_owner: str,
        model: Model | None = None,
    ) -> None:
        """Background coroutine: run the loop and record its terminal state.

        Wraps the seam's :meth:`~meho_backplane.agent.run.AgentRun.start` /
        :meth:`~meho_backplane.agent.run.AgentRun.result`; on success records
        the output, on :class:`AgentRunError` records the failure. Never
        re-raises — a failed run is a recorded ``failed`` row, not a crashed
        background task (an unhandled task exception would surface only as a
        log warning at GC time).

        A heartbeat sidecar (:func:`_heartbeat_loop`) runs alongside the
        loop for its whole lifetime (#1501): it keeps the run's lease fresh
        so the reaper does not reclaim a healthy long-running worker, and is
        cancelled in the ``finally`` once the loop terminates (success,
        failure, or cancel). If *this* task dies (worker recycle, unhandled
        crash), the sidecar dies with it -- the lease then lapses and the
        reaper drives the row to ``failed`` rather than leaving it stuck
        ``running``. The lifecycle's terminal-transition helpers already
        clear the lease, so a cleanly-finished run drops its lease before
        the sidecar is even cancelled; the cancel is belt-and-suspenders.

        Binds three contextvars around the loop, each scoped to this run:

        * :data:`~meho_backplane.agent.invoke.current_agent_run_id_var` --
          the parent id for any ``invoke_agent`` call the loop makes
          (the run-lineage key on the child ``agent_run`` row).
        * :data:`~meho_backplane.operations._audit.agent_session_id_var`
          (G11.4-T5 #1074) -- the session lineage key the dispatcher
          writes onto every per-tool-call ``audit_log`` row, so the
          G8.2-T3 #1011 reconstruct-sense replay can rebuild the
          agent's full session graph by ``agent_session_id``.
        * :data:`~meho_backplane.operations._audit.agent_run_audit_meta_var`
          (G11.4-T5 #1074) -- the model / provider / cost snapshot
          attribution-stamped onto every per-tool-call audit row's
          payload (per the C2 acceptance criteria).

        The task carries its own contextvar copy (``asyncio.create_task``
        snapshots the context), so the binds are isolated to this run.
        """
        run_token = current_agent_run_id_var.set(run_id)
        session_token = agent_session_id_var.set(run_id)
        meta_token = agent_run_audit_meta_var.set(meta)
        heartbeat = _LeaseHeartbeat(run_id, lease_owner)
        events = RunEventLog(run_id, operator.tenant_id)
        handle: AgentRunHandle | None = None
        try:
            try:
                handle = self._runtime.start(
                    definition,
                    operator,
                    inputs,
                    run_id=run_id,
                    model=model,
                    on_event=events.save_event,
                )
                result = await self._runtime.result(handle)
            except asyncio.CancelledError:
                # cancel_run wrote the terminal row; only charge the finished calls.
                heartbeat.settle()
                await _finish_despite_cancel(
                    self._charge_cancelled_run(run_id, request_usages=_handle_usages(handle))
                )
                raise
            except Exception as exc:
                heartbeat.settle()
                await self._record_loop_failure(run_id, exc, events, handle)
                return
            heartbeat.settle()
            await _finish_despite_cancel(self._finalize_success(run_id, result))
        finally:
            # Stop the heartbeat sidecar before resetting the contextvars:
            # the run has reached its terminal state (or is being cancelled),
            # so the lease no longer needs extending. Awaiting the cancel
            # keeps a stray "Task was destroyed but it is pending!" warning
            # from surfacing at GC under pytest-asyncio shutdown.
            await heartbeat.close()
            agent_run_audit_meta_var.reset(meta_token)
            agent_session_id_var.reset(session_token)
            current_agent_run_id_var.reset(run_token)

    # -- public surface ---------------------------------------------------

    async def run(
        self,
        operator: Operator,
        name: str,
        inputs: str,
        *,
        async_mode: bool = False,
    ) -> AgentRunOutcome:
        """Invoke an agent; block for short sync runs, hand back a handle else.

        Resolves the named, enabled definition for the operator's tenant,
        creates the durable run row, and launches the loop as a background
        task anchored in the run store. In ``async_mode`` the handle returns
        immediately. Otherwise the call awaits the run up to the
        server-side timeout; on timeout the still-running handle is returned
        with ``converted_to_async=True``.

        Raises:
            AgentNotFoundError: no such definition in the tenant.
            AgentDisabledError: the definition is disabled.
            BudgetExceededError: the per-identity / per-tenant /
                global pre-execution budget gate refused this run
                (G11.5-T6 #1080).
        """
        entry = await self._load_definition(operator, name)
        definition = self._to_agent_definition(entry)
        # G11.5-T6 #1080 — pre-execution budget gate. Refused runs
        # short-circuit *before* the durable row is created so a
        # kill-switched deploy doesn't fill the runs table with
        # ``failed`` rows on every retry. A degraded tier comes back as
        # a modified definition copy; the runtime picks the cheaper
        # backend via its normal resolver path.
        definition = await self._enforce_pre_run_budget(operator, definition)
        settings = get_settings()
        chosen, provider, model = self._choose_model(definition, operator)
        # Resource-server delegation (G11.2-T2 #816): a human triggered this
        # run, so bind the acting agent's principal as the RFC 8693 actor
        # while the loop task is created. ``asyncio.create_task`` snapshots
        # the contextvars, so the background task inherits actor_sub for its
        # whole life; every audit row its in-process tool calls produce records
        # operator_sub=human + actor_sub=agent. Keycloak has no delegation
        # token exchange, so MEHO synthesises the sub+act binding here.
        # The loop's tool calls get the person narrowed to the agent's own
        # limits (delegated_operator), so the stricter identity applies.
        #
        # Persist the durable run row *inside* the binding so a fail-closed
        # actor_delegation (empty identity_ref) raises before the row is
        # committed — never a ``running`` row with no backing task.
        with actor_delegation(entry.identity_ref):
            run_id, lease_owner = await self._create_run_row(
                operator, entry, provider=provider, model=model, identity_act=entry.identity_ref
            )
            # Unexecutable-runbook guard (#2077): a prompt instructing the
            # agent to execute a runbook can never be satisfied — the agent
            # meta-tool catalog has no runbook-execution tool — and the
            # observed failure mode is a zero-tool-call run that reports
            # ``succeeded`` with a hallucinated explanation. Fail the run
            # typed *before* launching the doomed loop; the row is created
            # first so the refusal is observable like any other terminal run.
            runbook = _unexecutable_runbook_instruction(definition, inputs)
            if runbook is not None:
                return await self._refuse_unexecutable_runbook(run_id, name, operator, runbook)
            task = self._launch_run(
                run_id,
                definition,
                delegated_operator(operator),
                inputs,
                meta=AgentRunAuditMeta(model=model, provider=provider),
                lease_owner=lease_owner,
                model=chosen,
            )

        _log.info(
            "agent_invoke_started",
            run_id=str(run_id),
            agent=name,
            async_mode=async_mode,
            operator_sub=operator.sub,
            tenant_id=str(operator.tenant_id),
        )

        if async_mode:
            return AgentRunOutcome(run_id=run_id, status=AgentRunStatus.RUNNING)

        return await self._await_bounded_sync_outcome(
            operator,
            run_id,
            task,
            timeout_seconds=settings.agent_sync_timeout_seconds,
            timeout_log_event="agent_invoke_converted_to_async",
        )

    async def _await_bounded_sync_outcome(
        self,
        operator: Operator,
        run_id: uuid.UUID,
        task: asyncio.Task[None],
        *,
        timeout_seconds: float,
        timeout_log_event: str,
    ) -> AgentRunOutcome:
        """Await *task* up to *timeout_seconds*; convert to async on timeout.

        The shared sync-wait tail of :meth:`run` and
        :meth:`_launch_scheduled_run`. The timeout abandons
        the *wait*, not the run — the loop keeps going in the background and
        stays pollable / reapable. On completion the durable row (the source
        of truth) is polled for the terminal outcome; on timeout the
        still-running handle is returned flagged ``converted_to_async``
        (logged under *timeout_log_event* so the two call sites stay
        distinguishable in logs).
        """
        # asyncio.wait neither cancels the task on timeout nor raises when the
        # task itself was cancelled (an operator cancel): then the stored
        # cancelled outcome is returned. A cancel of this caller still raises,
        # and any other task failure is raised by task.result() below.
        done, _pending = await asyncio.wait({task}, timeout=timeout_seconds)
        if not done:
            _log.info(
                timeout_log_event,
                run_id=str(run_id),
                timeout=timeout_seconds,
            )
            return AgentRunOutcome(
                run_id=run_id,
                status=AgentRunStatus.RUNNING,
                converted_to_async=True,
            )
        if not task.cancelled():
            task.result()

        view = await self.poll(operator, run_id)
        return AgentRunOutcome(
            run_id=run_id,
            status=view.status,
            output=view.output,
            error=view.error,
        )

    async def _authenticate_scheduled_agent(
        self,
        name: str,
        *,
        agent_client_id: str,
        agent_client_secret: SecretStr,
        settings: Settings,
    ) -> tuple[Operator, AgentDefinitionRead]:
        """Authenticate the agent's own identity and resolve its owned definition.

        Obtains a ``client_credentials`` token for *agent_client_id*, verifies
        the issued JWT, loads the named definition, and asserts the
        authenticated client owns it. Returns the verified ``operator`` and the
        ``entry`` for the caller to launch. Split out of :meth:`run_scheduled`
        so that method stays focused on the run-lifecycle (create row → launch
        → bounded wait) rather than the auth-and-bind preamble.

        ``agent_client_secret`` is a :class:`~pydantic.SecretStr` so it can
        never be rendered into a log line as a frame local on any exception
        path -- the value is unwrapped via ``.get_secret_value()`` only at
        the single :func:`get_client_credentials_token` call below.

        The login id of the verified agent is noted as a machine login
        (:func:`~meho_backplane.auth.machine_logins.note_machine_login`), the
        same as for a REST or MCP call, so it never counts as a person behind
        another login.

        Raises:
            AgentTokenError: the ``client_credentials`` grant failed.
            AgentInvocationError: the authenticated client does not own the
                named definition (cross-agent launch refused).
            AgentNotFoundError / AgentDisabledError: no enabled definition
                named *name* in the agent's tenant.
        """
        # Request the audience we then verify, so the token carries it even on
        # realms without a default audience mapper.
        token = await get_client_credentials_token(
            issuer_url=settings.keycloak_discovery_base,
            client_id=agent_client_id,
            client_secret=agent_client_secret.get_secret_value(),
            audience=settings.keycloak_audience,
        )
        operator = await verify_jwt_for_audience(
            f"Bearer {token}",
            expected_audience=settings.keycloak_audience,
        )
        entry = await self._load_definition(operator, name)
        # Bind the run to the authenticating agent: the definition's
        # ``identity_ref`` must name the client whose credentials authenticated
        # this call (``agent_client_id`` — the grant only succeeds if its secret
        # matches, so it is proven). Without this, agent A's credentials could
        # launch agent B's definition (any enabled one in the tenant) and
        # misattribute the audit trail. ``identity_ref`` is the ``agent:<name>``
        # client-id reference set at definition-create time, so the comparison
        # is against ``agent_client_id`` — not ``operator.sub`` (the service-
        # account UUID), which lives in a different identifier space.
        if entry.identity_ref != agent_client_id:
            raise AgentInvocationError(
                f"scheduled run rejected: agent credentials for {agent_client_id!r} "
                f"do not own definition {name!r} (identity_ref={entry.identity_ref!r})"
            )
        # A machine login never counts as a person behind another login.
        async with get_sessionmaker()() as session, session.begin():
            await note_machine_login(session, operator)
        return operator, entry

    async def run_scheduled(
        self,
        name: str,
        inputs: str,
        *,
        agent_client_id: str,
        agent_client_secret: SecretStr,
        work_ref: str | None = None,
    ) -> AgentRunOutcome:
        """Run an agent autonomously under its own ``client_credentials`` identity.

        No human initiator: the agent authenticates as itself via the
        ``client_credentials`` grant (a single
        :func:`~meho_backplane.auth.agent_token.get_client_credentials_token`
        call), so it is the *subject* (``operator_sub``=agent) and there is no
        separate actor — ``actor_sub`` stays ``NULL`` on every audit row the
        run produces (this method deliberately does **not** bind
        :func:`~meho_backplane.auth.delegation.actor_delegation`, unlike the
        human-initiated :meth:`run`).

        The scheduler that decides *when* to fire a run and supplies the agent
        credentials (from Vault / config) is G11.3's
        ``SCHEDULED``-trigger scope; this method is the authentication +
        audit-shape seam it calls. The wait on the loop is **bounded** by
        :attr:`Settings.agent_sync_timeout_seconds` (mirroring :meth:`run`):
        a run still executing at the deadline keeps going in the background
        (it is shielded from the wait's cancellation) and the call returns a
        :class:`AgentRunOutcome` flagged ``converted_to_async``. Without this
        bound a single hung or approval-gated run would block the serial
        scheduler tick — and strand the tick's advisory lock — until a pod
        restart (#1502); the lifecycle/reaper, not this wait, owns reclaiming
        an abandoned background run.

        Authentication + identity binding (token grant, JWT verify,
        owns-definition guard) is delegated to
        :meth:`_authenticate_scheduled_agent`.

        work_ref I3-T3 (#1663): when the firing trigger carries a
        *work_ref* (its change-ticket reference), it is bound onto the
        shared
        :data:`~meho_backplane.operations._audit.work_ref_var` ContextVar
        for the duration of this call. :meth:`_create_run_row` reads that
        ContextVar at run-create time, so the dispatched
        ``agent_run.work_ref`` lands the trigger's ref; the background
        loop task snapshots the ContextVar at
        :func:`asyncio.create_task` time (in :meth:`_launch_run`), so
        every per-tool-call audit row the run produces inherits it too.
        ``None`` leaves the binding untouched (the run lands ``NULL``
        work_ref, the pre-#1663 behaviour). This is the inheritance hop
        the Initiative #1654 builds across the previously-severed
        trigger -> dispatched-run seam.

        A trigger fired with no usable user prompt (empty / whitespace-only
        *inputs*, the common cause being a trigger created without
        ``inputs``) does **not** reach the model: the run row is finalised
        ``failed`` with a :data:`~meho_backplane.agent.run.SCHEDULED_RUN_NO_INPUT_CLASS`-tagged
        error and the returned :class:`AgentRunOutcome` carries
        ``status=FAILED`` (#1505). This is a returned terminal outcome, not
        a raised exception -- the scheduler treats it as a fired-but-failed
        trigger (a permanent misconfiguration), not a transient retry.

        Raises:
            AgentTokenError: the ``client_credentials`` grant failed.
            AgentInvocationError: the authenticated client does not own the
                named definition.
            AgentNotFoundError / AgentDisabledError: no enabled definition
                named *name* in the agent's tenant.
        """
        settings = get_settings()
        operator, entry = await self._authenticate_scheduled_agent(
            name,
            agent_client_id=agent_client_id,
            agent_client_secret=agent_client_secret,
            settings=settings,
        )
        # work_ref I3-T3 #1663: bind the firing trigger's change-ticket ref
        # onto the shared ContextVar so the dispatched run inherits it.
        # _create_run_row reads it at create time (-> agent_run.work_ref);
        # the background loop task snapshots it at create_task time (->
        # the run's audit rows). The bind is UNCONDITIONAL: a blank/None
        # trigger ref sets the ContextVar to None so the dispatched run
        # lands NULL work_ref deterministically -- a pre-existing ambient
        # work_ref bound elsewhere in this task's context can never bleed
        # into _create_run_row / agent_run.work_ref / downstream audit
        # lineage. The dispatched run's work_ref is exactly the trigger's
        # value (or None). reset() in finally restores the prior binding.
        cleaned_work_ref = work_ref.strip() if work_ref else None
        work_ref_token = work_ref_var.set(cleaned_work_ref)
        try:
            return await self._launch_scheduled_run(
                name, inputs, operator=operator, entry=entry, settings=settings
            )
        finally:
            work_ref_var.reset(work_ref_token)

    async def _refuse_scheduled_not_readable(
        self, run_id: uuid.UUID, name: str, operator: Operator
    ) -> AgentRunOutcome:
        """Finalise a created scheduled run ``failed`` with ``policy_not_readable``; no loop."""
        error = f"{SCHEDULED_RUN_POLICY_NOT_READABLE}: {_NOT_READABLE_RUN_TEXT}"
        _log.warning("agent_scheduled_policy_not_readable", run_id=str(run_id), agent=name)
        await RunEventLog(run_id, operator.tenant_id).save("error", {"error": error})
        await self._finalize_run(run_id, output=None, error=error)
        return AgentRunOutcome(run_id=run_id, status=AgentRunStatus.FAILED, error=error)

    async def _refuse_scheduled_no_input(
        self,
        run_id: uuid.UUID,
        name: str,
        operator: Operator,
    ) -> AgentRunOutcome:
        """Finalise an already-created scheduled run ``failed`` for no input (#1505).

        The run row exists (so the refusal is auditable in the runs table)
        but the loop is never launched: the row is finalised ``failed``
        with a :data:`~meho_backplane.agent.run.SCHEDULED_RUN_NO_INPUT_CLASS`-tagged
        error and no model call is made. Returns the terminal
        ``status=FAILED`` outcome the scheduler surfaces as
        ``scheduler_fired_run_failed``.
        """
        error = str(ScheduledRunNoInputError(agent=name))
        _log.warning(
            "agent_scheduled_no_input",
            run_id=str(run_id),
            agent=name,
            operator_sub=operator.sub,
            tenant_id=str(operator.tenant_id),
        )
        await RunEventLog(run_id, operator.tenant_id).save("error", {"error": error})
        await self._finalize_run(run_id, output=None, error=error)
        return AgentRunOutcome(
            run_id=run_id,
            status=AgentRunStatus.FAILED,
            error=error,
        )

    async def _refuse_unexecutable_runbook(
        self,
        run_id: uuid.UUID,
        name: str,
        operator: Operator,
        runbook: str,
    ) -> AgentRunOutcome:
        """Finalise an already-created run ``failed`` for an unexecutable runbook (#2077).

        Mirrors :meth:`_refuse_scheduled_no_input`: the run row exists (so
        the refusal is observable in the runs table and via ``poll``), but
        the loop is never launched and no model call is made — the run
        therefore completes with **zero** tool-call dispatches, verifiable
        via the audit log. The row is finalised ``failed`` with a
        :data:`~meho_backplane.agent.run.UNEXECUTABLE_RUNBOOK_CLASS`-tagged
        error, so callers probe the outcome object's ``error`` prefix rather
        than parsing free text — the honest terminal state the model would
        otherwise confabulate away.

        *runbook* is the slug the prompt referenced (``""`` when the
        instruction named no specific runbook).
        """
        error = str(UnexecutableRunbookReferenceError(agent=name, runbook=runbook or None))
        _log.warning(
            "agent_run_unexecutable_runbook",
            run_id=str(run_id),
            agent=name,
            runbook=runbook or None,
            operator_sub=operator.sub,
            tenant_id=str(operator.tenant_id),
        )
        await RunEventLog(run_id, operator.tenant_id).save("error", {"error": error})
        await self._finalize_run(run_id, output=None, error=error)
        return AgentRunOutcome(
            run_id=run_id,
            status=AgentRunStatus.FAILED,
            error=error,
        )

    async def _launch_scheduled_run(
        self,
        name: str,
        inputs: str,
        *,
        operator: Operator,
        entry: AgentDefinitionRead,
        settings: Settings,
    ) -> AgentRunOutcome:
        """Budget-gate, persist, launch, and bounded-wait a scheduled run.

        The run-lifecycle half of :meth:`run_scheduled`, kept separate from the
        auth-and-bind preamble. The wait on the background loop is bounded by
        ``settings.agent_sync_timeout_seconds``; on timeout the still-running
        handle is returned (``converted_to_async``) so the serial scheduler tick
        is not blocked and its advisory lock is released each cadence (#1502).
        """
        definition = self._to_agent_definition(entry)
        # G11.5-T6 #1080 — same pre-execution gate as :meth:`run`.
        # A scheduler-fired run is the most common cost-runaway shape
        # (a misconfigured cron firing every minute), so the gate is
        # critical here even when the operator is a service account
        # rather than a human.
        definition = await self._enforce_pre_run_budget(operator, definition)
        chosen, provider, model = self._choose_model(definition, operator)
        run_id, lease_owner = await self._create_run_row(
            operator,
            entry,
            provider=provider,
            model=model,
            trigger=AgentRunTrigger.SCHEDULED,
        )
        # No-input guard (#1505): a scheduled trigger fired with no usable
        # user prompt (the common cause: created without ``inputs``) would
        # reach the provider as a system-prompt-only request with an empty
        # ``messages`` array and come back as an opaque provider 400. Fail
        # the run typed *before* launching the doomed loop. The row is
        # created first so the refusal is visible in the runs table the
        # same as any other terminal scheduled run.
        # While a stored policy part of the tenant cannot be read, every call
        # waits for a person: MEHO does not start the scheduled run.
        if await _stored_policy_not_readable(operator):
            return await self._refuse_scheduled_not_readable(run_id, name, operator)
        if prompt_is_effectively_empty(inputs):
            return await self._refuse_scheduled_no_input(run_id, name, operator)
        # Unexecutable-runbook guard (#2077) — same shape as the direct
        # :meth:`run` path: fail typed before the doomed loop launches.
        runbook = _unexecutable_runbook_instruction(definition, inputs)
        if runbook is not None:
            return await self._refuse_unexecutable_runbook(run_id, name, operator, runbook)
        # No actor_delegation: the agent is the subject, not an actor on behalf
        # of a human, so actor_sub stays NULL.
        task = self._launch_run(
            run_id,
            definition,
            operator,
            inputs,
            meta=AgentRunAuditMeta(model=model, provider=provider),
            lease_owner=lease_owner,
            model=chosen,
        )
        _log.info(
            "agent_scheduled_started",
            run_id=str(run_id),
            agent=name,
            operator_sub=operator.sub,
            tenant_id=str(operator.tenant_id),
        )
        # Bound the wait so a hung/approval-gated run cannot block the
        # serial scheduler tick (and strand its advisory lock) until a
        # pod restart (#1502); the reaper owns reclaiming an abandoned run.
        return await self._await_bounded_sync_outcome(
            operator,
            run_id,
            task,
            timeout_seconds=settings.agent_sync_timeout_seconds,
            timeout_log_event="agent_scheduled_converted_to_async",
        )

    def _launch_run(
        self,
        run_id: uuid.UUID,
        definition: AgentDefinition,
        operator: Operator,
        inputs: str,
        *,
        meta: AgentRunAuditMeta,
        lease_owner: str,
        model: Model | None = None,
    ) -> asyncio.Task[None]:
        """Launch the loop as a background task anchored in the run store.

        The store holds a strong reference so the task is not GC'd
        mid-flight (asyncio weakly references bare tasks) and survives the
        request that created it; a done-callback evicts the entry on
        completion so a long-lived worker does not accumulate finished runs.

        *meta* is the agent-run audit snapshot threaded into every
        per-tool-call audit row's payload (G11.4-T5 #1074) -- carried
        into the background task via
        :data:`~meho_backplane.operations._audit.agent_run_audit_meta_var`
        in :meth:`_run_loop_to_completion`. *lease_owner* is the
        per-process stamp :meth:`_create_run_row` wrote with the lease;
        the loop's heartbeat sidecar reuses it (#1501). *model* is the
        model :meth:`_choose_model` built, named by *meta*.

        The task copies the log context without the role note of the
        person's request (:func:`without_tenant_role_source`): the run acts
        with the agent's narrowed login, so its audit rows carry no note.
        """
        with without_tenant_role_source():
            task = asyncio.create_task(
                self._run_loop_to_completion(
                    run_id,
                    definition,
                    operator,
                    inputs,
                    meta=meta,
                    lease_owner=lease_owner,
                    model=model,
                ),
                name=f"agent-invoke-{run_id}",
            )
        self._store[run_id] = _RunState(
            task=task,
            operator_sub=operator.sub,
            tenant_id=operator.tenant_id,
        )

        def _evict(_task: asyncio.Task[None], rid: uuid.UUID = run_id) -> None:
            self._store.pop(rid, None)

        task.add_done_callback(_evict)
        return task

    async def poll(self, operator: Operator, run_id: uuid.UUID) -> AgentRunStatusView:
        """Return the durable state of a run the operator's tenant owns.

        Reads the ``agent_run`` row (the durable source of truth), so it
        works after the creating request has returned and even after the
        in-memory task is gone. A cross-tenant / unknown id raises
        :class:`AgentRunNotFoundError`. The view carries ``output`` and
        ``error`` only when :func:`run_output_visible_to` allows it.
        """
        sessionmaker = get_sessionmaker()
        async with sessionmaker() as session:
            row = await run_lifecycle.get_run(session, run_id)
            if row is None or row.tenant_id != operator.tenant_id:
                raise AgentRunNotFoundError(run_id)
            agent_name = await _resolve_run_agent_name(
                session, tenant_id=operator.tenant_id, row=row
            )
            root_trigger = await _root_trigger(session, row)
            return _row_to_view(
                row,
                agent_name=agent_name,
                show_output=run_output_visible_to(row, operator, root_trigger=root_trigger),
            )

    async def cancel(self, operator: Operator, run_id: uuid.UUID) -> AgentRunSummary:
        """Cancel a non-terminal run the operator's tenant owns.

        The operator-facing cancel path behind ``POST
        /api/v1/agents/runs/{handle}/cancel`` and ``meho agent
        run-cancel``. It wraps the shared
        :func:`~meho_backplane.operations.agent_run.cancel_run` service
        helper -- the *same* terminal-transition path the reaper writes
        through -- so the durable ``cancelled`` state and the
        ``agent_run.completed`` outbox event
        (:func:`~meho_backplane.operations.agent_run.transition` emits one
        for every terminal transition, cancellation included) are produced
        by one code path, never a second status-write.

        Tenant isolation is enforced here, before the service call: a
        cross-tenant / unknown handle raises :class:`AgentRunNotFoundError`
        (mapped to 404 by the boundary) so a run's existence is not leaked
        across tenants -- the same posture :meth:`poll` takes. The service
        helper additionally raises
        :class:`~meho_backplane.operations.agent_run.IllegalTransitionError`
        for an already-terminal run (mapped to 409) and
        :class:`~meho_backplane.operations.agent_run.UnauthorizedCancellationError`
        for a sub-operator role (mapped to 403). An ``awaiting_approval``
        run cancels cleanly (the state machine permits the edge); its
        pending approval is left to expire / be rejected on resume rather
        than being force-decided here.

        This records the durable cancel and stops the loop: on this worker
        the loop task is cancelled at once; on another worker the loop stops
        when its heartbeat finds that the run does not hold its lease any more. The
        calls the run made before it stopped are charged to the person's
        spend cap.

        Raises:
            AgentRunNotFoundError: no run for *run_id* in the tenant.
            run_lifecycle.UnauthorizedCancellationError: the operator's
                role ranks below the cancel minimum.
            run_lifecycle.RunNotOwnedCancellationError: the operator is
                not the run's owner and not a person with the
                ``tenant_admin`` role or a platform admin in the tenant.
                The run goes on.
            run_lifecycle.IllegalTransitionError: the run is already
                terminal (succeeded / failed / cancelled).
        """
        sessionmaker = get_sessionmaker()
        async with sessionmaker() as session:
            row = await run_lifecycle.get_run(session, run_id)
            if row is None or row.tenant_id != operator.tenant_id:
                raise AgentRunNotFoundError(run_id)
            cancelled = await run_lifecycle.cancel_run(session, run_id, operator=operator)
            await session.commit()
            # Stop the loop on this worker now. A run on another worker stops
            # when its heartbeat finds the lease gone.
            state = self._store.get(run_id)
            if state is not None and state.tenant_id == operator.tenant_id:
                state.task.cancel()
            agent_name = await _resolve_run_agent_name(
                session, tenant_id=operator.tenant_id, row=cancelled
            )
            return _row_to_summary(cancelled, agent_name=agent_name)

    async def list_runs(
        self,
        operator: Operator,
        *,
        work_ref: str | None = None,
        status: AgentRunStatus | None = None,
        agent_name: str | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> list[AgentRunSummary]:
        """List the operator's tenant's runs, newest first (work_ref I3-T2).

        Reads the durable ``agent_run`` rows, tenant-isolated to the
        operator's tenant. ``work_ref`` (when not ``None``) narrows to
        runs of that external change ticket (the whole id);
        ``status`` (when not ``None``) narrows to one lifecycle state;
        ``agent_name`` (when not ``None``) narrows to runs produced by
        that agent definition. An ``agent_name`` that matches no
        definition in the tenant yields an empty list rather than an
        error, so the filter cannot probe definition existence beyond
        what the list already reveals (#2472). Each row's ``agent_name``
        is resolved read-time from its ``agent_definition_id`` in one
        batched lookup. The slice is bounded server-side -- the operation
        clamps the page size -- so a single call never scans an unbounded
        table.
        """
        sessionmaker = get_sessionmaker()
        async with sessionmaker() as session:
            agent_definition_id: uuid.UUID | None = None
            if agent_name is not None:
                agent_definition_id = await run_lifecycle.resolve_agent_definition_id(
                    session, tenant_id=operator.tenant_id, name=agent_name
                )
                if agent_definition_id is None:
                    return []
            rows = await run_lifecycle.list_runs(
                session,
                tenant_id=operator.tenant_id,
                work_ref=work_ref,
                status=status,
                agent_definition_id=agent_definition_id,
                limit=limit,
                offset=offset,
            )
            names = await run_lifecycle.resolve_agent_names(
                session,
                tenant_id=operator.tenant_id,
                definition_ids=[
                    r.agent_definition_id for r in rows if r.agent_definition_id is not None
                ],
            )
            return [
                _row_to_summary(
                    r,
                    agent_name=(
                        names.get(r.agent_definition_id)
                        if r.agent_definition_id is not None
                        else None
                    ),
                )
                for r in rows
            ]

    async def stream_events(
        self,
        operator: Operator,
        name: str,
        inputs: str,
    ) -> AsyncGenerator[tuple[uuid.UUID, AgentRunEvent]]:
        """Run an agent inline and yield ``(run_id, event)`` for SSE.

        Drives the seam's :meth:`~meho_backplane.agent.run.AgentRun.stream_events`
        inline in the calling coroutine (the SSE response task), recording a
        durable run row first so the stream's events share a poll-able run
        handle. The terminal event (``final`` / ``error``) is also written
        to the run row, so a consumer that streamed a run can still poll its
        recorded outcome afterward.

        Raises:
            AgentNotFoundError / AgentDisabledError: same as :meth:`run`.
            BudgetExceededError: the per-identity / per-tenant /
                global pre-execution budget gate refused this run
                (G11.5-T6 #1080). The boundary maps it to a 4xx
                response before the SSE connection is opened.
        """
        entry = await self._load_definition(operator, name)
        # Same delegation binding as :meth:`run`: the person stays the
        # subject and the definition's agent is the actor (#4237). The
        # binding holds only inside a step of the run (the next event, and
        # the close of the inner stream: heartbeat stop, final run state).
        # The caller gets each event with its own actor, so the row of the
        # person's request names the person, also when the client goes
        # away while an event is sent. The first binding fails closed on an
        # empty actor before the run starts.
        with actor_delegation(entry.identity_ref):
            stream = self._stream_delegated_run(operator, entry, name, inputs)
        try:
            while True:
                with actor_delegation(entry.identity_ref):
                    try:
                        item = await anext(stream)
                    except StopAsyncIteration:
                        break
                yield item
        finally:
            with actor_delegation(entry.identity_ref):
                await stream.aclose()

    async def _stream_delegated_run(
        self,
        operator: Operator,
        entry: AgentDefinitionRead,
        name: str,
        inputs: str,
    ) -> AsyncGenerator[tuple[uuid.UUID, AgentRunEvent]]:
        """The body of :meth:`stream_events`, run inside the actor binding."""
        definition = self._to_agent_definition(entry)
        # G11.5-T6 #1080 — pre-execution budget gate. Raised
        # *before* the durable row is created so the SSE consumer
        # gets a clean 4xx rather than a stream that opens and
        # immediately emits a terminal ERROR event (which an
        # ``EventSource`` client would auto-reconnect into).
        definition = await self._enforce_pre_run_budget(operator, definition)
        chosen, provider, model = self._choose_model(definition, operator)
        run_id, lease_owner = await self._create_run_row(
            operator, entry, provider=provider, model=model, identity_act=entry.identity_ref
        )

        # Unexecutable-runbook guard (#2077) — same refusal as :meth:`run`,
        # surfaced stream-shaped: one terminal ``error`` frame (so the SSE
        # consumer sees how the run ended) and the durable row finalised
        # ``failed`` with the machine-classifiable error. No heartbeat /
        # contextvar binds are needed: the loop never starts.
        runbook = _unexecutable_runbook_instruction(definition, inputs)
        if runbook is not None:
            outcome = await self._refuse_unexecutable_runbook(run_id, name, operator, runbook)
            yield run_id, AgentRunEvent(kind=AgentRunEventKind.ERROR, data={"error": outcome.error})
            return

        terminal_output: dict[str, object] | None = None
        terminal_error: str | None = None
        # The FINAL event carries the run's usage; finalize charges it to the
        # person's spend cap, the same as :meth:`_run_loop_to_completion`.
        usage: TokenUsage | None = None
        request_usages: tuple[TokenUsage, ...] = ()
        # Tally ``TURN`` events (one per model-request node, so == the
        # non-streamed ``request_count``) to persist at finalize (#2743).
        turns = 0
        # Bind the lineage contextvar so an ``invoke_agent`` call inside the
        # streamed run records its child against this run (G11.1-T7 #1067). The
        # stream runs inline in the SSE response coroutine, so the token reset
        # in ``finally`` keeps the bind from leaking past the stream.
        #
        # G11.4-T5 #1074 -- also bind the session id + audit meta
        # contextvars so the dispatcher's per-tool-call audit rows
        # carry the run's lineage key + the model/provider snapshot.
        # Same finally-token discipline; identical inline scope.
        run_token = current_agent_run_id_var.set(run_id)
        session_token = agent_session_id_var.set(run_id)
        meta_token = agent_run_audit_meta_var.set(
            AgentRunAuditMeta(model=model, provider=provider),
        )
        # Heartbeat sidecar (#1501): the streamed run executes inline in the
        # SSE coroutine, so a hung tool call or a slow model would let the
        # lease lapse and the reaper reclaim a live stream. Keep the lease
        # fresh for the stream's lifetime; cancel it once the stream
        # terminates (final/error event, client disconnect, cancel).
        heartbeat = _LeaseHeartbeat(run_id, lease_owner)
        events = RunEventLog(run_id, operator.tenant_id)
        # Usage of the requests the run finished, kept current by the runtime,
        # so a run that ends by an error or a closed stream is still charged.
        usage_sink: list[TokenUsage] = []
        stream: AsyncIterator[AgentRunEvent] | None = None
        try:
            with without_tenant_role_source():
                stream = self._runtime.stream_events(
                    definition,
                    delegated_operator(operator),
                    inputs,
                    run_id,
                    usage_sink=usage_sink,
                    model=chosen,
                )
            while True:
                # The run acts with the agent's narrowed login: each step of
                # the run (the next event and its save) runs without the role
                # note of the person's request, so the run's audit rows carry
                # none. The caller has the note at every yield: its request
                # row keeps it, also when the client goes away during a send.
                with without_tenant_role_source():
                    try:
                        event = await anext(stream)
                    except StopAsyncIteration:
                        break
                    if event.kind is AgentRunEventKind.FINAL:
                        terminal_output = _project_output(event.data.get("output"))
                        usage = event.usage
                        request_usages = event.request_usages
                    elif event.kind is AgentRunEventKind.ERROR:
                        terminal_error = str(event.data.get("error"))
                    elif event.kind is AgentRunEventKind.TURN:
                        turns += 1
                    await events.save_event(event)
                yield run_id, event
        except Exception as exc:
            # The runtime failed, also at its start: the run ends as failed.
            terminal_error = str(exc)
            raise
        finally:
            # The loop is over: a lost lease must not cancel this task while
            # the run is closed.
            heartbeat.settle()
            try:
                # Close the runtime's stream here, in this task, when the
                # client went away mid-run: left open, the loop would be closed
                # later by the garbage collector in another task, where the
                # loop's cancel scope does not belong.
                aclose = getattr(stream, "aclose", None)
                if aclose is not None:
                    with without_tenant_role_source():
                        await aclose()
            except Exception as exc:
                # Closing the stream failed: the run ends failed, not cancelled.
                if terminal_output is None and terminal_error is None:
                    terminal_error = str(exc)
                raise
            finally:
                try:
                    await heartbeat.close()
                finally:
                    agent_run_audit_meta_var.reset(meta_token)
                    agent_session_id_var.reset(session_token)
                    current_agent_run_id_var.reset(run_token)
                    # No final and no error event: the stream stopped before
                    # the run ended (the client went away). The run did not
                    # succeed.
                    stopped = terminal_output is None and terminal_error is None
                    await _finish_despite_cancel(
                        self._finalize_run(
                            run_id,
                            output=terminal_output,
                            error=terminal_error,
                            usage=usage,
                            turns=turns,
                            request_usages=request_usages or tuple(usage_sink),
                            cancel_reason=_STREAM_STOPPED_TEXT if stopped else None,
                        )
                    )


async def _resolve_child_definition(
    operator: Operator,
    agent_name: str,
) -> AgentDefinition | None:
    """Resolve a child agent name to a runnable seam definition, or ``None``.

    The :class:`~meho_backplane.agent.invoke.ChildAgentResolver` the live
    invoker injects into the seam (G11.1-T7 #1067). Looks the definition up
    scoped to the operator's tenant via :class:`AgentDefinitionService`, so a
    cross-tenant or unknown name simply does not resolve; a ``enabled=False``
    definition also returns ``None``. ``invoke_agent`` surfaces a ``None`` as a
    structured :class:`~pydantic_ai.ModelRetry`. Mirrors
    :meth:`AgentInvoker._load_definition` but returns ``None`` instead of
    raising, per the resolver protocol.

    The owner rule is the same as for a direct run: a machine login
    resolves only the definitions whose ``identity_ref`` is its own client
    id. A person resolves any enabled definition of the tenant. A definition
    whose agent login is revoked does not resolve.
    """
    service = AgentDefinitionService()
    entry = await service.get(operator.tenant_id, agent_name)
    if entry is None or not entry.enabled:
        return None
    if await _agent_login_revoked(operator.tenant_id, entry.identity_ref):
        _log.info("agent_invoke_child_revoked", agent=agent_name, tenant_id=str(operator.tenant_id))
        return None
    if not is_human_principal(operator) and entry.identity_ref != operator.client_id:
        _log.info(
            "agent_invoke_child_not_owned",
            agent=agent_name,
            client_id=operator.client_id,
            tenant_id=str(operator.tenant_id),
        )
        return None
    return AgentInvoker._to_agent_definition(entry)


async def _agent_login_revoked(tenant_id: uuid.UUID, identity_ref: str) -> bool:
    """Return ``True`` when the tenant's agent principal *identity_ref* is revoked.

    The kill switch of an agent login. A definition with no principal row
    is left to the other checks (the definition write already requires a
    registered principal). A database error raises, so no run starts.
    """
    async with get_sessionmaker()() as session:
        revoked = (
            await session.execute(
                select(AgentPrincipal.revoked).where(
                    AgentPrincipal.tenant_id == tenant_id,
                    AgentPrincipal.keycloak_client_id == identity_ref,
                )
            )
        ).scalar_one_or_none()
    return bool(revoked)


async def _record_child_run(
    *,
    operator: Operator,
    definition: AgentDefinition,
    parent_run_id: uuid.UUID | None,
) -> tuple[uuid.UUID, str]:
    """Persist a child ``agent_run`` row linked to its parent; return ``(id, owner)``.

    The :class:`~meho_backplane.agent.invoke.ChildRunRecorder` the live invoker
    injects (G11.1-T7 #1067). The seam value object carries neither the
    persisted ``agent_definition_id`` nor the ``model_tier`` the run row
    records, so the definition is re-resolved by ``(tenant, name)`` to recover
    them; the row is then created with ``trigger=agent-invoked`` + the parent
    linkage and transitioned to ``running``, committed in its own transaction
    so the child run is inspectable while it executes (mirrors
    :meth:`AgentInvoker._create_run_row`).

    The child records the actor in force for the parent run as its
    ``identity_act`` (#4237): the parent's agent on a direct run, ``None``
    on a scheduled run.

    Like the top-level path (#1501), the row is leased in the same
    transaction as the ``running`` transition; the lease owner is returned so
    the ``invoke_agent`` tool can heartbeat the child for its loop's lifetime
    and the reaper can reclaim a child whose worker died mid-flight.

    work_ref I3-T2 (#1662): the child run inherits the parent's external
    change-ticket reference off the shared
    :data:`~meho_backplane.operations._audit.work_ref_var` ContextVar -- the
    same boundary the top-level path reads in
    :meth:`AgentInvoker._create_run_row`. Children are recorded inside the
    parent's ``invoker.run`` call, so the var is still bound at child-creation
    time and the child lands the same ``work_ref`` as its parent instead of
    ``None``.

    The row's *terminal* state is closed by the companion
    :func:`_finalize_child_run` (G11.1-T8 #1087) after the child loop returns,
    so the child reaches ``succeeded`` / ``failed``. A definition deleted
    between resolution and recording raises
    :class:`~meho_backplane.agent.run.AgentRunError`, surfaced by
    ``invoke_agent`` as a ``ModelRetry``.
    """
    service = AgentDefinitionService()
    entry = await service.get(operator.tenant_id, definition.name)
    if entry is None:
        raise AgentRunError(f"agent definition {definition.name!r} no longer exists")
    settings = get_settings()
    # The child runs on the same runtime as its parent, and the live
    # resolver sends every tier to one backend, so the parent's model
    # (bound for the parent's tool calls) is the child's model too (#5850).
    parent_meta = agent_run_audit_meta_var.get()
    if parent_meta is not None and parent_meta.provider and parent_meta.model:
        provider, model = parent_meta.provider, parent_meta.model
    else:
        provider, model = _split_model_id(settings_model_id())
    owner = _lease_owner()
    sessionmaker = get_sessionmaker()
    async with sessionmaker() as session:
        row = await run_lifecycle.create_run(
            session,
            tenant_id=operator.tenant_id,
            identity_sub=operator.sub,
            identity_act=resolve_actor_sub(),
            trigger=AgentRunTrigger.AGENT_INVOKED,
            model_tier=entry.model_tier,
            agent_definition_id=entry.id,
            parent_run_id=parent_run_id,
            work_ref=work_ref_var.get(),
        )
        await run_lifecycle.start_run(session, row, provider=provider, model=model)
        await run_lifecycle.claim_lease(
            session,
            row,
            owner=owner,
            ttl_seconds=settings.agent_run_lease_ttl_seconds,
        )
        child_run_id = row.id
        await session.commit()
    return child_run_id, owner


async def _finalize_child_run(
    run_id: uuid.UUID,
    *,
    output: object,
    error: str | None,
    usage: TokenUsage | None = None,
) -> None:
    """Close a recorded child ``agent_run`` row to its terminal state.

    The :class:`~meho_backplane.agent.invoke.ChildRunFinalizer` the live invoker
    injects (G11.1-T8 #1087), the companion to :func:`_record_child_run`. After
    the child loop returns or fails, ``invoke_agent`` calls this with the child's
    loop ``output`` (on success) or the ``error`` (on
    :class:`~meho_backplane.agent.run.AgentRunError`), so the child row reaches
    ``succeeded`` / ``failed`` instead of staying stuck ``running``. Reuses
    :meth:`AgentInvoker._finalize_run`'s shape verbatim -- load the row fresh
    (the create transaction is long closed), project the raw output with
    :func:`_project_output`, apply ``succeed_run`` / ``fail_run``, and swallow
    :class:`~meho_backplane.operations.agent_run.IllegalTransitionError` when a
    terminal state already landed (e.g. an operator cancelled the child
    mid-flight -- the cancel already wrote the terminal row).

    On success the row also stores the child's own token counts (*usage*,
    #5853), with no cost and no spend-limit increment: the child's tokens are
    already in the parent run's total, and the parent run pays for them.
    """
    await AgentInvoker._finalize_run(
        run_id,
        output=None if error is not None else _project_output(output),
        error=error,
        usage=usage,
        charge=False,
    )


async def _resolve_run_agent_name(
    session: AsyncSession,
    *,
    tenant_id: uuid.UUID,
    row: AgentRunRow,
) -> str | None:
    """Resolve one run row's producing-agent name (``None`` if unresolvable).

    Read-time back-link for the single-row surfaces (poll / cancel): an
    ad-hoc run (no ``agent_definition_id``) short-circuits to ``None``
    without a query; otherwise the name is looked up tenant-scoped, so a
    dangling soft-FK (definition deleted after the run) also yields
    ``None``.
    """
    if row.agent_definition_id is None:
        return None
    names = await run_lifecycle.resolve_agent_names(
        session, tenant_id=tenant_id, definition_ids=[row.agent_definition_id]
    )
    return names.get(row.agent_definition_id)


#: The triggers of runs that act as the agent's own login, not for a person.
_AGENT_OWN_LOGIN_TRIGGERS: Final[frozenset[str]] = frozenset(
    {AgentRunTrigger.SCHEDULED.value, AgentRunTrigger.EVENT.value}
)


async def _root_trigger(session: AsyncSession, row: AgentRunRow) -> str:
    """Return the trigger of the first run in *row*'s chain of parent runs.

    A child run (``agent-invoked``) follows its ``parent_run_id`` up, at
    most ``agent_invoke_max_depth`` steps. When a parent is missing or in
    another tenant, the walk stops at the child, so the child keeps its
    own ``agent-invoked`` trigger.
    """
    current = row
    for _ in range(get_settings().agent_invoke_max_depth):
        if current.trigger != AgentRunTrigger.AGENT_INVOKED.value or current.parent_run_id is None:
            break
        parent = await run_lifecycle.get_run(session, current.parent_run_id)
        if parent is None or parent.tenant_id != row.tenant_id:
            break
        current = parent
    return current.trigger


def run_output_visible_to(row: AgentRunRow, operator: Operator, *, root_trigger: str) -> bool:
    """Whether *operator* may read the ``output`` and ``error`` of the run in *row*.

    *root_trigger* is the trigger of the first run in the chain (see
    :func:`_root_trigger`); for a run that is not a child it is the run's
    own trigger. A direct run, and each child run under it, acts for the
    person who started it. Its output can hold that person's private
    memory notes, so only that person reads its output and error. Other
    people in the tenant see its state and token usage. A scheduled or
    event run, and each child run under it, acts as the agent's own
    login. Its output and error are for the people in the tenant and for
    that login itself. Another agent or service login, and every hosted
    agent run that acts for a person, see only its state: such a run can
    hold rights the reader lacks. A hosted run is refused even for the
    same agent, because its agent ID (the sign-in client name) is not the
    same kind of ID as the run's login ID, so the two cannot be matched.
    A run of another tenant is never visible.
    """
    if row.tenant_id != operator.tenant_id:
        return False
    if row.identity_sub == operator.sub:
        return True
    if root_trigger not in _AGENT_OWN_LOGIN_TRIGGERS:
        return False
    if resolve_actor_sub() is not None:
        return False
    return is_human_principal(operator)


def _row_to_view(
    row: AgentRunRow, *, agent_name: str | None = None, show_output: bool = True
) -> AgentRunStatusView:
    """Project an ``agent_run`` row onto the poll-time view.

    *agent_name* is the producing definition's name, resolved read-time by
    the caller from the row's ``agent_definition_id`` (``None`` for an
    ad-hoc run or a dangling soft-FK); the id itself is read straight off
    the row. With *show_output* false, ``output`` and ``error`` are
    ``None``.
    """
    return AgentRunStatusView(
        run_id=row.id,
        status=AgentRunStatus(row.status),
        turns=row.turns,
        provider=row.provider,
        model=row.model,
        output=row.output if show_output else None,
        error=row.error if show_output else None,
        agent_definition_id=row.agent_definition_id,
        agent_name=agent_name,
        identity_sub=row.identity_sub,
        identity_act=row.identity_act,
        input_tokens=row.input_tokens,
        output_tokens=row.output_tokens,
        cache_read_tokens=row.cache_read_tokens,
        cache_write_tokens=row.cache_write_tokens,
    )


def _row_to_summary(row: AgentRunRow, *, agent_name: str | None = None) -> AgentRunSummary:
    """Project an ``agent_run`` row onto the list-row summary (no output blob).

    *agent_name* is the producing definition's name, resolved read-time by
    the caller from the row's ``agent_definition_id`` (``None`` for an
    ad-hoc run or a dangling soft-FK); the id itself is read straight off
    the row.
    """
    return AgentRunSummary(
        run_id=row.id,
        status=AgentRunStatus(row.status),
        trigger=row.trigger,
        model_tier=row.model_tier,
        provider=row.provider,
        model=row.model,
        turns=row.turns,
        work_ref=row.work_ref,
        created_at=row.created_at,
        started_at=row.started_at,
        ended_at=row.ended_at,
        agent_definition_id=row.agent_definition_id,
        agent_name=agent_name,
        identity_sub=row.identity_sub,
        identity_act=row.identity_act,
    )


def _project_output(output: object) -> dict[str, object]:
    """Project a loop output onto the run row's JSON ``output`` column.

    The column is JSON-object shaped, so a free-text answer is wrapped as
    ``{"text": ...}`` and a structured dict passes through. Mirrors the
    ``output`` contract :class:`~meho_backplane.db.models.AgentRun`
    documents ("structured output when the agent declared an output_type,
    or a ``{"text": ...}`` projection otherwise").
    """
    if isinstance(output, dict):
        return output
    return {"text": output if isinstance(output, str) else str(output)}


#: Process-wide singleton. The in-memory run store must be shared across
#: every request handler in the worker (a per-request invoker would lose
#: the background-task anchor the moment the request returned), so the
#: invoker is a module singleton — the same shape the broadcast client
#: uses.
_INVOKER: AgentInvoker | None = None


def get_agent_invoker() -> AgentInvoker:
    """Return the process-wide :class:`AgentInvoker`, creating on first call.

    Every REST route / MCP tool / CLI-backing handler shares one invoker so
    the in-memory run store (the background-task liveness anchor) is shared.
    """
    global _INVOKER
    if _INVOKER is None:
        _INVOKER = AgentInvoker()
    return _INVOKER


def reset_agent_invoker_for_testing(invoker: AgentInvoker | None = None) -> None:
    """Replace (or clear) the singleton — test seam only.

    Passing an *invoker* installs it (so a test can inject a deterministic
    seam); passing ``None`` clears the cache so the next
    :func:`get_agent_invoker` builds a fresh default.
    """
    global _INVOKER
    _INVOKER = invoker
