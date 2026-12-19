# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""On-disk retry spool for result batches that failed to POST.

When the uplink to central is down, a satellite runner keeps executing
locally and persists each un-posted :class:`RunnerResultBatch` to a plain
JSON file. The next tick drains the spool oldest-first, stopping at the
first re-post failure so ordering is preserved and a still-down uplink
does not spin.

Design:

* **One file per batch**, named ``<epoch_ms>-<seq>-<uuid4>.json`` so a
  lexical sort is chronological. ``<seq>`` is a per-instance monotonic
  counter that disambiguates batches written within the same millisecond
  (deterministic drain / drop order); ``<epoch_ms>`` keeps files written
  across process restarts ordered.
* **Atomic writes** — content is written to a ``.tmp`` sibling then
  :func:`os.replace`\\d into place, so a crash mid-write never leaves a
  half-written batch a later drain would choke on.
* **Set-aside folder** — a batch that MEHO refuses every time is moved to the
  ``set-aside`` folder inside the spool folder, together with the status and
  the code MEHO answered with (no free text), and a mark that says whether
  MEHO has saved the notice of that batch. The runner reads the folder only
  to send the notices that MEHO has not saved, and the count; it never sends
  a set-aside batch again. It keeps at most ``max_files`` batches: before one more
  is set aside past the limit, the oldest set-aside batch is removed and a
  warning names its file, its status and its code.
* **Bounded** — before each write, oldest files are dropped until adding
  one more stays within ``max_files``; each drop logs a warning. A runner
  partitioned for a long time sheds the oldest results rather than filling
  the disk.
"""

from __future__ import annotations

import contextlib
import itertools
import json
import os
import time
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import cast

import structlog
from pydantic import TypeAdapter

from meho_backplane.runner.wire import (
    RESULTS_PER_BATCH_MAX,
    RunnerResult,
    RunnerResultBatch,
    SetAsideNotice,
)

__all__ = ["ExecutedCommandStore", "ResultSpool"]


def _log() -> structlog.typing.FilteringBoundLogger:
    """Get the logger on each call, not once at import.

    A module-level logger keeps an old log setup, and ``capture_logs`` in a
    later test then misses its lines. See ``_log`` in
    :mod:`meho_backplane.runner.loop` for the full reason.
    """
    return cast("structlog.typing.FilteringBoundLogger", structlog.get_logger(__name__))


_TMP_SUFFIX = ".tmp"
_SET_ASIDE_DIR = "set-aside"
#: The mark in a set-aside file: true once MEHO saved its notice, or once the
#: runner dropped it.
_NOTICE_DONE = "notice_done"
#: Reads the results of a set-aside batch with no length limit: a runner older
#: than the limit could set aside a batch with more results.
_RESULTS_ADAPTER = TypeAdapter(list[RunnerResult])


def _batch_files(folder: Path) -> list[Path]:
    """Return the batch files of *folder*, oldest-first. Excludes ``.tmp``."""
    return sorted(p for p in folder.glob("*.json") if not p.name.endswith(_TMP_SUFFIX))


class ResultSpool:
    """A directory of un-posted result batches, drained oldest-first."""

    def __init__(self, spool_dir: str | os.PathLike[str], *, max_files: int) -> None:
        self._dir = Path(spool_dir)
        self._max_files = max_files
        self._seq = itertools.count()

    def _list_files(self) -> list[Path]:
        """Return spooled batch files, oldest-first. Excludes ``.tmp``."""
        if not self._dir.exists():
            return []
        return _batch_files(self._dir)

    def write_batch(self, batch: RunnerResultBatch) -> Path:
        """Persist *batch* atomically and return its file path."""
        self._dir.mkdir(parents=True, exist_ok=True)
        self._enforce_cap()
        name = f"{int(time.time() * 1000):013d}-{next(self._seq):06d}-{uuid.uuid4().hex}.json"
        final = self._dir / name
        tmp = self._dir / (name + _TMP_SUFFIX)
        tmp.write_text(batch.model_dump_json(), encoding="utf-8")
        os.replace(tmp, final)
        _log().info("runner_spool_write", path=str(final), results=len(batch.results))
        return final

    def load_oldest_first(self) -> list[tuple[Path, RunnerResultBatch]]:
        """Return ``(path, batch)`` pairs, oldest-first.

        Unreadable / corrupt files are logged and skipped rather than
        stalling the drain — a truncated file from a crashed write should
        not wedge the spool forever.

        The log line names only the error class: the message of a check
        error can quote the file, and the file can hold a secret value that
        a runner older than the cleanup wrote.

        A file with more than :data:`RESULTS_PER_BATCH_MAX` results (written
        by a runner older than that limit) is first split into files of at
        most that many results, in the same place in the order.
        """
        self._split_long_batches()
        out: list[tuple[Path, RunnerResultBatch]] = []
        for path in self._list_files():
            try:
                batch = RunnerResultBatch.model_validate_json(path.read_text(encoding="utf-8"))
            except (OSError, ValueError) as exc:
                _log().warning("runner_spool_unreadable", path=str(path), error=type(exc).__name__)
                continue
            out.append((path, batch))
        return out

    def _split_long_batches(self) -> None:
        """Split each spool file with too many results into files MEHO takes.

        The parts are named ``<old name>-<part>.json``, so they sort where the
        old file was and in their own order. The old file is removed after
        all parts are in place. A crash in between sends some results twice;
        MEHO saves a result once (by ``result_uid``).
        """
        for path in self._list_files():
            try:
                data = json.loads(path.read_text(encoding="utf-8"))
                results = data["results"]
            except (OSError, ValueError, KeyError, TypeError):
                continue  # load_oldest_first logs it
            if not isinstance(results, list) or len(results) <= RESULTS_PER_BATCH_MAX:
                continue
            try:
                for part, start in enumerate(range(0, len(results), RESULTS_PER_BATCH_MAX)):
                    # Only the first part keeps the other fields of the batch.
                    head = data if part == 0 else {"runner_id": data.get("runner_id")}
                    chunk = {**head, "results": results[start : start + RESULTS_PER_BATCH_MAX]}
                    final = path.with_name(f"{path.stem}-{part:04d}.json")
                    tmp = final.with_name(final.name + _TMP_SUFFIX)
                    tmp.write_text(json.dumps(chunk), encoding="utf-8")
                    os.replace(tmp, final)
            except OSError as exc:
                # A full disk: keep the old file and try again on the next tick.
                _log().warning(
                    "runner_spool_split_failed", path=str(path), error=type(exc).__name__
                )
                continue
            self.remove(path)
            _log().info("runner_spool_split", path=str(path), results=len(results))

    def remove(self, path: Path) -> None:
        """Delete a spooled file after it has been re-posted."""
        with contextlib.suppress(FileNotFoundError):
            path.unlink()

    def set_aside(
        self, path: Path, batch: RunnerResultBatch, *, status: int, code: str | None
    ) -> None:
        """Move the spooled batch at *path* to the set-aside folder, with its reason.

        The new file holds the status, the code, the time and the batch. The
        spool file is removed after the new file is in place.
        """
        target_dir = self._dir / _SET_ASIDE_DIR
        target_dir.mkdir(parents=True, exist_ok=True)
        self._enforce_set_aside_cap(target_dir)
        final = target_dir / path.name
        tmp = target_dir / (path.name + _TMP_SUFFIX)
        record = {
            "status": status,
            "code": code,
            "set_aside_at": datetime.now(UTC).isoformat(),
            _NOTICE_DONE: False,
            "batch": json.loads(batch.model_dump_json()),
        }
        tmp.write_text(json.dumps(record), encoding="utf-8")
        os.replace(tmp, final)
        self.remove(path)
        _log().warning(
            "runner_batch_set_aside",
            path=str(final),
            results=len(batch.results),
            status=status,
            code=code,
        )

    @staticmethod
    def notices_of(
        batch: RunnerResultBatch, *, status: int, code: str | None
    ) -> list[SetAsideNotice]:
        """The notices for the results of a set-aside *batch*."""
        return ResultSpool._notices_of_results(batch.results, status=status, code=code)

    @staticmethod
    def _notices_of_results(
        results: list[RunnerResult], *, status: int, code: str | None
    ) -> list[SetAsideNotice]:
        """The notices for *results* of a set-aside batch."""
        return [
            SetAsideNotice(
                check_ref=result.check_ref,
                result_uid=result.result_uid,
                status=status,
                code=code,
                produced_at=result.produced_at,
            )
            for result in results
        ]

    def waiting_notices(self) -> list[tuple[str, list[SetAsideNotice]]]:
        """The notices of each set-aside file whose notice MEHO has not saved, oldest-first.

        A file that cannot be read is left out; the count still names it.
        """
        target_dir = self._dir / _SET_ASIDE_DIR
        if not target_dir.exists():
            return []
        out: list[tuple[str, list[SetAsideNotice]]] = []
        for path in _batch_files(target_dir):
            try:
                record = json.loads(path.read_text(encoding="utf-8"))
                if record.get(_NOTICE_DONE) is True:
                    continue
                results = _RESULTS_ADAPTER.validate_python(record["batch"]["results"])
                notices = self._notices_of_results(
                    results, status=record["status"], code=record.get("code")
                )
            except (OSError, ValueError, KeyError, TypeError, AttributeError):
                continue
            out.append((path.name, notices))
        return out

    def mark_notices_done(self, names: list[str]) -> None:
        """Mark the set-aside files *names*: their notices are not sent again.

        A mark that cannot be written (a full disk, a folder that cannot be
        written) is logged once for its file, and the runner goes on with its
        tick. The notice of that file may then go out again on a later tick;
        MEHO saves a notice it already has only once.
        """
        target_dir = self._dir / _SET_ASIDE_DIR
        for name in names:
            path = target_dir / name
            try:
                record = json.loads(path.read_text(encoding="utf-8"))
                record[_NOTICE_DONE] = True
            except (OSError, ValueError, TypeError):
                # Removed by the folder limit, or unreadable: nothing to mark.
                continue
            tmp = target_dir / (name + _TMP_SUFFIX)
            try:
                tmp.write_text(json.dumps(record), encoding="utf-8")
                os.replace(tmp, path)
            except OSError as exc:
                with contextlib.suppress(OSError):
                    tmp.unlink(missing_ok=True)
                _log().warning("runner_set_aside_mark_failed", path=name, error=str(exc))

    def _enforce_set_aside_cap(self, target_dir: Path) -> None:
        """Remove the oldest set-aside batches until one more stays within ``max_files``."""
        files = _batch_files(target_dir)
        while files and len(files) >= self._max_files:
            oldest = files.pop(0)
            status: object = None
            code: object = None
            with contextlib.suppress(OSError, ValueError, TypeError, AttributeError):
                record = json.loads(oldest.read_text(encoding="utf-8"))
                status, code = record.get("status"), record.get("code")
            with contextlib.suppress(FileNotFoundError):
                oldest.unlink()
            _log().warning(
                "runner_set_aside_overflow_drop",
                path=oldest.name,
                status=status,
                code=code,
                max_files=self._max_files,
            )

    def set_aside_summary(self) -> tuple[int, datetime | None]:
        """Return how many batches are set aside and when the newest was set aside."""
        target_dir = self._dir / _SET_ASIDE_DIR
        if not target_dir.exists():
            return 0, None
        files = _batch_files(target_dir)
        newest: datetime | None = None
        for path in files:
            try:
                raw = json.loads(path.read_text(encoding="utf-8"))["set_aside_at"]
                at = datetime.fromisoformat(raw)
            except (OSError, ValueError, KeyError, TypeError):
                continue
            newest = at if newest is None or at > newest else newest
        return len(files), newest

    def _enforce_cap(self) -> None:
        """Drop oldest files until one more write stays within the cap."""
        files = self._list_files()
        while len(files) >= self._max_files:
            oldest = files.pop(0)
            with contextlib.suppress(FileNotFoundError):
                oldest.unlink()
            _log().warning(
                "runner_spool_overflow_drop",
                path=str(oldest),
                max_files=self._max_files,
            )


class ExecutedCommandStore:
    """Persisted record-before-execute set of gateway command ids (#2500).

    The runner's half of the at-most-once guarantee: a gateway command's
    UUID is the request id, and it is recorded on disk **before** the
    handler is dispatched, so a crash between record and execute still
    refuses re-execution on redelivery. The produced :class:`RunnerResult`
    is persisted alongside the marker so a redelivery whose central
    consumption latch has not yet closed can be **re-submitted** rather than
    re-run (the centre's ``consumed_at`` latch makes re-submission safe).

    One file per command id, ``<command_id>.json``, in a dedicated subdir of
    the runner's spool directory:

    * :meth:`record` atomically creates an empty marker (``O_CREAT|O_EXCL``),
      returning ``True`` only for the caller that created it — the
      record-before-execute step.
    * :meth:`store_result` atomically overwrites the marker with the result
      JSON (tmp + :func:`os.replace`), after the handler ran.
    * :meth:`load_result` returns the stored result, or ``None`` when the id
      is unknown **or** the marker is still empty (recorded but the execution
      never produced a stored result — e.g. a crash mid-dispatch).
    """

    def __init__(self, executed_dir: str | os.PathLike[str]) -> None:
        self._dir = Path(executed_dir)

    def _path(self, command_id: str) -> Path:
        return self._dir / f"{command_id}.json"

    def record(self, command_id: str) -> bool:
        """Atomically record *command_id* before execution.

        Returns ``True`` when this call created the marker (proceed to
        execute), ``False`` when it already existed (a duplicate delivery —
        never re-execute).
        """
        self._dir.mkdir(parents=True, exist_ok=True)
        try:
            fd = os.open(self._path(command_id), os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        except FileExistsError:
            return False
        os.close(fd)
        return True

    def has(self, command_id: str) -> bool:
        """Whether *command_id* has been recorded (executed or in-flight)."""
        return self._path(command_id).exists()

    def store_result(self, command_id: str, result: RunnerResult) -> None:
        """Persist *result* for a recorded *command_id* (atomic overwrite)."""
        self._dir.mkdir(parents=True, exist_ok=True)
        final = self._path(command_id)
        tmp = final.with_suffix(final.suffix + _TMP_SUFFIX)
        tmp.write_text(result.model_dump_json(), encoding="utf-8")
        os.replace(tmp, final)

    def load_result(self, command_id: str) -> RunnerResult | None:
        """Return the stored result for *command_id*, or ``None``.

        ``None`` covers both an unknown id and a recorded-but-empty marker
        (recorded before execute, no result stored yet). A corrupt file is
        logged and treated as absent rather than raising into the tick loop.
        """
        path = self._path(command_id)
        try:
            raw = path.read_text(encoding="utf-8")
        except FileNotFoundError:
            return None
        if not raw:
            return None
        try:
            return RunnerResult.model_validate_json(raw)
        except ValueError as exc:
            _log().warning(
                "runner_executed_store_unreadable", path=str(path), error=type(exc).__name__
            )
            return None
