# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Satellite-runner startup + interval-tick loop.

The runner's cadence is moulded on the in-process interval-tick sweepers
(:func:`meho_backplane.topology.scheduler._scheduler_loop`,
:func:`meho_backplane.memory.expiry._sweeper_loop`) — a sweep-then-sleep
forever loop with a fully-guarded body — **not** the DB-session-bound
scheduler trigger loop, which a runner (no local Postgres) cannot run.
Sweep-then-sleep (rather than sleep-then-sweep) so a fresh runner polls
immediately; the sleep-first rationale of the memory sweeper (dodging
eager-init races) does not apply to the runner's tiny startup.

Each tick, in order:

1. drain the on-disk retry spool oldest-first, then tell MEHO about results
   of set-aside batches, also while other batches still wait in the spool.
   After a start, the runner also tells MEHO how many batches its set-aside
   folder holds, once, also when it has no notice to send,
2. fetch the assignment (echoing the cached digest as ``known_version``;
   a ``304`` or a fetch failure keeps the cached assignment so the runner
   keeps executing while the uplink is down),
3. execute each work item locally,
4. post the results in batches of at most
   :data:`~meho_backplane.runner.wire.RESULTS_PER_BATCH_MAX`; on failure,
   spool the batch and the batches after it. When a saved batch could not
   be sent in step 1, the new batches go into the spool behind it instead,
   so MEHO gets the results of a check in the order the runner made them.

A wire version refusal on **any** of these calls ends the tick: the runner
logs both versions, drops the cached assignment and runs nothing until an
operator updates one side, because it cannot read central's work
correctly. Results not yet sent stay in the spool (a refused re-post
leaves the file, a refused fresh batch is spooled), so nothing is lost.

:func:`run_runner` is the synchronous entry the ``__main__`` module calls.
It loads config (surfacing :class:`RunnerConfigError` to the caller for a
clean exit 1), then runs the async loop under :func:`asyncio.run` with
SIGTERM/SIGINT wired to cancel the loop task for a clean exit 0.
"""

from __future__ import annotations

import asyncio
import contextlib
import signal
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import cast

import structlog

from meho_backplane.connectors._shared.log_host import origin_for_log
from meho_backplane.connectors.registry import _eager_import_connectors
from meho_backplane.logging import configure_logging
from meho_backplane.runner import wire
from meho_backplane.runner.client import (
    ASSIGNMENT_UNCHANGED,
    RunnerClient,
    RunnerClientError,
    RunnerWireVersionMismatchError,
)
from meho_backplane.runner.executor import execute_work_item
from meho_backplane.runner.login import open_signed_jwt_login
from meho_backplane.runner.settings import RunnerSettings, get_runner_settings
from meho_backplane.runner.spool import ResultSpool
from meho_backplane.runner.wire import (
    RESULTS_PER_BATCH_MAX,
    RefusedResult,
    RunnerAssignment,
    RunnerResultBatch,
    RunnerWorkItem,
    SetAsideNotice,
)
from meho_backplane.scheduler.cron import next_fire_after

__all__ = [
    "NOTICE_DROP_AFTER_TRIES",
    "SET_ASIDE_AFTER_TRIES",
    "SET_ASIDE_MIN_SPAN",
    "run_one_tick",
    "run_runner",
]

#: How often MEHO may refuse the same saved batch with an answer that a retry
#: does not change before the runner sets the batch aside: 3. A single refusal
#: can come from a deploy that is in progress; three in a row are not.
SET_ASIDE_AFTER_TRIES = 3

#: The shortest time from the first to the last of those refusals: 5 minutes.
#: A deploy can answer a client error (for example a 404) for a few quick
#: ticks. Refusals that come faster keep the batch in its place, so good
#: results are not set aside for a short outage.
SET_ASIDE_MIN_SPAN = timedelta(minutes=5)

#: How often MEHO may answer a notice post with a client error that a retry
#: does not change, in a row, before the runner drops those notices: 3. Those
#: refusals must also span at least :data:`SET_ASIDE_MIN_SPAN`, like the
#: refusals of a batch, so a short deploy drops nothing.
NOTICE_DROP_AFTER_TRIES = 3


def _now() -> datetime:
    return datetime.now(UTC)


def _log() -> structlog.typing.FilteringBoundLogger:
    """Get the logger on each call, not once at import.

    The production log setup caches a logger on its first use, together with
    the log setup of that moment. In the tests, each app start makes a new log
    setup. A module-level logger then still writes to the old one, and a later
    ``structlog.testing.capture_logs`` does not see its lines. So the log checks
    failed only when another test had used this logger first. Getting the
    logger on each call always uses the current setup, like
    :mod:`meho_backplane.checks.runner`.
    """
    return cast("structlog.typing.FilteringBoundLogger", structlog.get_logger(__name__))


@dataclass
class _Refusals:
    """How often MEHO refused one saved batch, and when the first refusal came."""

    tries: int
    first_at: datetime


@dataclass
class RunnerState:
    """Mutable per-process tick state.

    The cached assignment, its digest, and the time each scheduled item last
    ran (keyed by ``check_ref``).
    """

    assignment: RunnerAssignment | None = None
    assignment_version: str | None = None
    last_run: dict[str, datetime] = field(default_factory=dict)
    #: Failed sends of each saved batch (by file name) that MEHO refused with
    #: an answer a retry does not change.
    refusals: dict[str, _Refusals] = field(default_factory=dict)
    #: Results of set-aside batches that MEHO has not been told about yet.
    notices: list[SetAsideNotice] = field(default_factory=list)
    #: The set-aside file of the notices, in the order of ``notices``: the file
    #: name and how many of its notices still wait.
    notice_files: list[tuple[str, int]] = field(default_factory=list)
    #: Notice posts in a row that MEHO answered with a client error that a
    #: retry does not change, and when the first of them came.
    notice_refusals: _Refusals | None = None
    #: True once MEHO has the set-aside count of this start.
    summary_sent: bool = False


def _is_due(item: RunnerWorkItem, last_run: datetime | None, now: datetime) -> bool:
    """True when *item* should run at *now*.

    An item without a schedule runs on every tick. An item with a
    ``next_due_at`` that this runner has not run since that time runs once
    that time has come: on the first tick, after a restart, after
    ``meho sensor run`` and for the shorter retry of a waiting state change.
    After that run, and for a scheduled item without a ``next_due_at``, the
    item runs again once its interval has passed or its cron expression has
    a match after the last run, until MEHO sends a new due time. A cron
    expression the runner cannot read runs the item on every tick, so the
    check still reports.
    """
    due_at = item.next_due_at
    if due_at is not None and (last_run is None or last_run < due_at):
        return due_at <= now
    if last_run is None:
        return True
    if item.cron_expr:
        try:
            return next_fire_after(item.cron_expr, last_run, item.timezone or "UTC") <= now
        except ValueError:
            return True
    if item.interval_seconds is not None:
        return last_run + timedelta(seconds=item.interval_seconds) <= now
    return True


async def run_one_tick(
    *,
    client: RunnerClient,
    spool: ResultSpool,
    state: RunnerState,
    runner_id: str,
) -> None:
    """Run a single tick: drain spool, fetch, execute, report.

    Extracted from the forever loop so it is directly testable. Never
    raises for an expected condition (down uplink) — those are logged and
    turned into spool writes / cache reuse.
    """
    _log().info("runner_tick_start", cached_version=state.assignment_version)
    try:
        if not state.notices:
            _load_waiting_notices(spool, state)
        spool_empty = await _drain_spool(client, spool, state)
        # Not tied to an empty spool: when MEHO refuses each new batch (a wrong
        # clock), batches keep waiting and the checks must still say why.
        await _send_notices(client, spool, state, runner_id)
        await _fetch_assignment(client, state)
        await _execute_and_report(client, spool, state, runner_id, post_now=spool_empty)
    except RunnerWireVersionMismatchError as exc:
        # Central speaks another wire version, whichever call said so: run
        # nothing until an operator updates one side. Dropping the cache
        # keeps an old assignment from running on a later tick while central
        # refuses this runner. Unsent results are already in the spool.
        _log().error(
            "runner_wire_version_mismatch",
            runner_wire_version=wire.SCHEMA_VERSION,
            error=str(exc),
        )
        state.assignment = None
        state.assignment_version = None
        return
    _log().info("runner_tick_done", cached_version=state.assignment_version)


async def _fetch_assignment(client: RunnerClient, state: RunnerState) -> None:
    """Fetch the assignment into *state*; a ``304`` or a failed fetch keeps the cache."""
    try:
        fetched = await client.fetch_assignment(state.assignment_version)
    except RunnerWireVersionMismatchError:
        raise
    except RunnerClientError as exc:
        # Uplink down: keep executing the last cached assignment.
        _log().warning("runner_assignment_fetch_failed", error=str(exc))
        fetched = ASSIGNMENT_UNCHANGED
    # Only a fresh assignment replaces the cache.
    if isinstance(fetched, RunnerAssignment):
        state.assignment = fetched
        state.assignment_version = fetched.assignment_version


async def _execute_and_report(
    client: RunnerClient,
    spool: ResultSpool,
    state: RunnerState,
    runner_id: str,
    *,
    post_now: bool,
) -> None:
    """Run the due items and send their results.

    With *post_now* false, a saved batch is still waiting in the spool. The
    new batch then goes into the spool behind it, because MEHO keeps only the
    newest reading of a check: a newer result sent first would make MEHO drop
    the waiting one as old.
    """
    assignment = state.assignment
    if assignment is None or not assignment.items:
        return
    now = datetime.now(UTC)
    due = [
        item for item in assignment.items if _is_due(item, state.last_run.get(item.check_ref), now)
    ]
    if not due:
        return
    for item in due:
        state.last_run[item.check_ref] = now
    results = [await execute_work_item(item) for item in due]
    # MEHO takes at most RESULTS_PER_BATCH_MAX results in one batch.
    batches = [
        RunnerResultBatch(
            runner_id=runner_id, results=results[start : start + RESULTS_PER_BATCH_MAX]
        )
        for start in range(0, len(results), RESULTS_PER_BATCH_MAX)
    ]
    for index, batch in enumerate(batches):
        if not post_now:
            _log().info("runner_results_queued_behind_spool", results=len(batch.results))
            spool.write_batch(batch)
            continue
        try:
            _log_refused(await client.post_results(batch))
        except RunnerClientError as exc:
            # Keep the results for a later tick, also when central refused the
            # wire version: the refusal is handled by the tick after spooling.
            # The batches after this one go into the spool behind it.
            _log().warning("runner_results_post_failed", results=len(batch.results), error=str(exc))
            path = spool.write_batch(batch)
            if exc.is_permanent:
                state.refusals[path.name] = _Refusals(tries=1, first_at=_now())
            if isinstance(exc, RunnerWireVersionMismatchError):
                for later in batches[index + 1 :]:
                    spool.write_batch(later)
                raise
            post_now = False


def _log_refused(refused: list[RefusedResult]) -> None:
    """Log each result MEHO refused. A ``future_time`` refusal means this clock is ahead."""
    for entry in refused:
        _log().error(
            "runner_result_refused_by_central",
            result_uid=entry.result_uid,
            reason=entry.reason,
        )


async def _drain_spool(client: RunnerClient, spool: ResultSpool, state: RunnerState) -> bool:
    """Re-post spooled batches oldest-first, stopping at the first failure.

    Returns True when no saved batch is left that must come first. A failure
    that can pass (no connection, a time-out, a 5xx answer, a rate limit, a
    login to renew) leaves the batch in its place and stops the drain, so
    results reach MEHO in order. A batch that MEHO refuses with another client
    error :data:`SET_ASIDE_AFTER_TRIES` times, over at least
    :data:`SET_ASIDE_MIN_SPAN`, is set aside, and the drain goes on with the
    next one. A wire version refusal propagates to the tick after
    leaving the file in place, so the tick ends without running cached work.
    """
    for path, batch in spool.load_oldest_first():
        try:
            _log_refused(await client.post_results(batch))
        except RunnerWireVersionMismatchError:
            raise
        except RunnerClientError as exc:
            if exc.is_permanent and _refused_enough(state, path.name):
                _set_aside(spool, state, path, batch, exc)
                continue
            # Still down, or a refusal that may pass: leave this and the rest.
            _log().warning("runner_spool_drain_failed", path=str(path), error=str(exc))
            return False
        state.refusals.pop(path.name, None)
        spool.remove(path)
    return True


def _refused_enough(state: RunnerState, name: str) -> bool:
    """Count one more refusal of the saved batch *name*; True when it is to be set aside."""
    now = _now()
    refusals = state.refusals.setdefault(name, _Refusals(tries=0, first_at=now))
    refusals.tries += 1
    return refusals.tries >= SET_ASIDE_AFTER_TRIES and now - refusals.first_at >= SET_ASIDE_MIN_SPAN


def _set_aside(
    spool: ResultSpool,
    state: RunnerState,
    path: Path,
    batch: RunnerResultBatch,
    exc: RunnerClientError,
) -> None:
    """Move *batch* to the set-aside folder and queue a notice for each of its results."""
    status = exc.status_code or 0
    spool.set_aside(path, batch, status=status, code=exc.code)
    state.refusals.pop(path.name, None)
    _queue_notices(spool, state, path.name, spool.notices_of(batch, status=status, code=exc.code))


def _queue_notices(
    spool: ResultSpool, state: RunnerState, name: str, notices: list[SetAsideNotice]
) -> None:
    """Queue the notices of the set-aside file *name*; a file without one is done at once."""
    if not notices:
        spool.mark_notices_done([name])
        return
    state.notices.extend(notices)
    state.notice_files.append((name, len(notices)))
    state.notice_refusals = None


def _load_waiting_notices(spool: ResultSpool, state: RunnerState) -> None:
    """Queue the notices of the set-aside files that are not marked yet.

    Runs at the start of a tick while no notice waits, so a runner that
    restarted still tells MEHO about batches it set aside before. A file is
    marked when the last of its notices is saved or dropped, so every notice
    of a file whose notices went out only in part is sent again; MEHO writes
    each notice once.
    """
    for name, notices in spool.waiting_notices():
        _queue_notices(spool, state, name, notices)


def _notices_done(spool: ResultSpool, state: RunnerState, count: int) -> None:
    """Take the first *count* notices off the queue; mark each file whose notices are all done."""
    del state.notices[:count]
    done: list[str] = []
    while count > 0 and state.notice_files:
        name, waiting = state.notice_files[0]
        if waiting > count:
            state.notice_files[0] = (name, waiting - count)
            break
        count -= waiting
        done.append(name)
        state.notice_files.pop(0)
    if done:
        spool.mark_notices_done(done)


def _notice_refused_enough(state: RunnerState, *, permanent: bool) -> bool:
    """Count one more failed notice post; True when its notices are to be dropped.

    A failure that can pass starts the count again. A client error that a
    retry does not change counts; the notices are dropped after
    :data:`NOTICE_DROP_AFTER_TRIES` of them that span at least
    :data:`SET_ASIDE_MIN_SPAN`.
    """
    if not permanent:
        state.notice_refusals = None
        return False
    now = _now()
    if state.notice_refusals is None:
        state.notice_refusals = _Refusals(tries=0, first_at=now)
    refusals = state.notice_refusals
    refusals.tries += 1
    return (
        refusals.tries >= NOTICE_DROP_AFTER_TRIES and now - refusals.first_at >= SET_ASIDE_MIN_SPAN
    )


async def _send_notices(
    client: RunnerClient, spool: ResultSpool, state: RunnerState, runner_id: str
) -> None:
    """Tell MEHO about set-aside results, in a batch with no results.

    MEHO then shows the checks of those results as ``unknown`` with the reason
    that the result was refused, and shows the count of set-aside batches. The
    notice goes out in the tick that set the batch aside, also while other
    batches wait in the spool. It holds no result, so it never passes a waiting
    one, and MEHO keeps a newer counted result of the check. One post holds at
    most ``wire.SET_ASIDE_NOTICES_MAX`` notices; the rest go out on the next
    tick. The notices stay queued when the send fails (also when MEHO answers
    503 because it could not save them), and the next tick sends them again.
    After :data:`NOTICE_DROP_AFTER_TRIES` client errors in a row that a retry
    does not change, and only when they span at least
    :data:`SET_ASIDE_MIN_SPAN`, the runner drops the notices of that post with
    one warning. A refusal that comes sooner keeps the notices. When new
    notices join the queue, the count of refusals starts again. The runner
    marks a set-aside file when the last of its notices is saved or dropped.
    When the runner restarts while part of a file waits, it sends every notice
    of that file again, and MEHO writes each notice once.

    After a start, the runner sends the count of set-aside batches and the
    time of the newest one in its first notice post, also when it has no
    notice to send. That post goes out in the first tick, after any saved
    batches of the spool. So MEHO has the right count also after a restart or
    after an operator emptied the folder.
    """
    if not state.notices and state.summary_sent:
        return
    sending = state.notices[: wire.SET_ASIDE_NOTICES_MAX]
    total, last_at = spool.set_aside_summary()
    batch = RunnerResultBatch(
        runner_id=runner_id,
        results=[],
        set_aside=sending,
        set_aside_total=total,
        set_aside_last_at=last_at,
    )
    try:
        await client.post_results(batch)
    except RunnerWireVersionMismatchError:
        raise
    except RunnerClientError as exc:
        _log().warning("runner_set_aside_notice_failed", error=str(exc))
        if _notice_refused_enough(state, permanent=exc.is_permanent):
            _log().warning(
                "runner_set_aside_notices_dropped",
                status=exc.status_code,
                code=exc.code,
                dropped=len(sending),
            )
            state.notice_refusals = None
            state.summary_sent = True
            _notices_done(spool, state, len(sending))
        return
    state.notice_refusals = None
    state.summary_sent = True
    _notices_done(spool, state, len(sending))


async def _run_loop(settings: RunnerSettings) -> None:
    """The forever loop: sweep, sleep one cadence, repeat.

    Per-tick ``try`` / ``except`` means an unexpected error logs and waits
    for the next cadence rather than killing the loop. ``CancelledError``
    (from the SIGTERM/SIGINT handler cancelling this task) propagates so
    the process unwinds and exits cleanly.
    """
    _log().info(
        "runner_started",
        runner_id=settings.runner_id,
        central_url=origin_for_log(settings.central_url),
        tick_interval_seconds=settings.tick_interval_seconds,
        spool_dir=settings.spool_dir,
    )
    state = RunnerState()
    spool = ResultSpool(settings.spool_dir, max_files=settings.spool_max_files)
    provider = await open_signed_jwt_login(settings)
    async with RunnerClient(
        central_url=settings.central_url,
        runner_id=settings.runner_id,
        token=None if provider is not None else settings.runner_token,
        token_provider=provider,
    ) as client:
        while True:
            try:
                await run_one_tick(
                    client=client, spool=spool, state=state, runner_id=settings.runner_id
                )
            except asyncio.CancelledError:
                raise
            except Exception:
                _log().warning("runner_tick_failed", exc_info=True)
            await asyncio.sleep(settings.tick_interval_seconds)


def _install_signal_handlers(loop: asyncio.AbstractEventLoop, task: asyncio.Task[None]) -> None:
    """Wire SIGTERM/SIGINT to cancel *task* for a clean shutdown."""

    def _cancel(signum: int) -> None:
        _log().info("runner_shutdown_signal", signal=signal.Signals(signum).name)
        task.cancel()

    for sig in (signal.SIGTERM, signal.SIGINT):
        # ``add_signal_handler`` is unimplemented on some platforms
        # (e.g. Windows ProactorEventLoop); tolerate its absence.
        with contextlib.suppress(NotImplementedError):
            loop.add_signal_handler(sig, _cancel, sig)


async def _async_main(settings: RunnerSettings) -> None:
    loop = asyncio.get_running_loop()
    task = asyncio.create_task(_run_loop(settings), name="runner-tick-loop")
    _install_signal_handlers(loop, task)
    with contextlib.suppress(asyncio.CancelledError):
        await task


def run_runner() -> None:
    """Configure logging, load config, import connectors, run the loop.

    Raises:
        RunnerConfigError: a required ``MEHO_RUNNER_*`` var is missing or
            malformed. The ``__main__`` entrypoint catches it and exits 1.
    """
    configure_logging()
    settings = get_runner_settings()
    _eager_import_connectors()
    asyncio.run(_async_main(settings))
