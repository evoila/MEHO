# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Spool files written by a runner older than the 1,000-results limit.

An older runner could spool a batch with more results than MEHO now takes,
and could store a check error with a secret value in it. After an update the
runner must still send those results, in order, and must not copy a secret
value from such a file into a log line.
"""

from __future__ import annotations

import json
import os
import uuid
from pathlib import Path

import httpx
import pytest
from structlog.testing import capture_logs

from meho_backplane.runner.client import RunnerClient
from meho_backplane.runner.loop import RunnerState, run_one_tick
from meho_backplane.runner.spool import ExecutedCommandStore, ResultSpool
from meho_backplane.runner.wire import RESULTS_PER_BATCH_MAX, RunnerAssignment, RunnerResult

#: A made-up secret; no log line may hold it.
_SECRET = "zq-made-up-4b81c0de92"


def _result(ref: str) -> dict[str, object]:
    return json.loads(
        RunnerResult(
            result_uid=uuid.uuid4().hex, check_ref=ref, op_id="net.tcp_check", status="ok"
        ).model_dump_json()
    )


def _old_file(folder: Path, name: str, refs: list[str]) -> Path:
    """Write a spool file the way an older runner did: any number of results."""
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / f"{name}-{uuid.uuid4().hex}.json"
    path.write_text(
        json.dumps({"runner_id": "r1", "results": [_result(ref) for ref in refs]}),
        encoding="utf-8",
    )
    return path


def _log_text(logs: list[dict[str, object]]) -> str:
    return json.dumps(logs, default=str)


def test_an_old_long_file_is_split_into_batches_in_order(tmp_path: Path) -> None:
    count = 2 * RESULTS_PER_BATCH_MAX + 1
    old = _old_file(tmp_path, "0000000000001-000000", [f"c{n}" for n in range(count)])
    _old_file(tmp_path, "0000000000002-000000", ["newer"])
    spool = ResultSpool(tmp_path, max_files=100)

    loaded = spool.load_oldest_first()

    assert [len(batch.results) for _path, batch in loaded] == [
        RESULTS_PER_BATCH_MAX,
        RESULTS_PER_BATCH_MAX,
        1,
        1,
    ]
    refs = [r.check_ref for _path, batch in loaded for r in batch.results]
    assert refs == [f"c{n}" for n in range(count)] + ["newer"]
    assert not old.exists()
    assert all(batch.runner_id == "r1" for _path, batch in loaded)


@pytest.mark.parametrize("count", [0, 1, RESULTS_PER_BATCH_MAX])
def test_a_file_within_the_limit_is_left_as_it_is(tmp_path: Path, count: int) -> None:
    old = _old_file(tmp_path, "0000000000001-000000", [f"c{n}" for n in range(count)])
    spool = ResultSpool(tmp_path, max_files=100)

    loaded = spool.load_oldest_first()

    assert [(path, len(batch.results)) for path, batch in loaded] == [(old, count)]


@pytest.mark.parametrize("body", ["{not json", '{"results": "x"}', "[]", ""])
def test_a_broken_file_is_not_split_and_is_skipped(tmp_path: Path, body: str) -> None:
    folder = tmp_path / "spool"
    folder.mkdir()
    path = folder / "0000000000001-000000-a.json"
    path.write_text(body, encoding="utf-8")
    spool = ResultSpool(folder, max_files=100)

    assert spool.load_oldest_first() == []
    assert [p.name for p in folder.iterdir()] == [path.name]


def test_a_split_that_cannot_write_keeps_the_old_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    old = _old_file(tmp_path, "0000000000001-000000", ["c"] * (RESULTS_PER_BATCH_MAX + 1))
    spool = ResultSpool(tmp_path, max_files=100)

    def disk_full(_src: object, _dst: object) -> None:
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(os, "replace", disk_full)
    with capture_logs() as logs:
        loaded = spool.load_oldest_first()

    assert old.exists()
    assert loaded == []  # too long to send as it is; the next tick tries again
    assert any(entry["event"] == "runner_spool_split_failed" for entry in logs)


async def test_a_tick_sends_every_result_of_an_old_long_file_in_order(
    tmp_path: Path,
) -> None:
    count = RESULTS_PER_BATCH_MAX + 5
    _old_file(tmp_path, "0000000000001-000000", [f"c{n}" for n in range(count)])
    posted: list[list[str]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/assignment"):
            return httpx.Response(304)
        refs = [entry["check_ref"] for entry in json.loads(request.content)["results"]]
        if refs:
            posted.append(refs)
        return httpx.Response(200, json={"accepted": len(refs), "duplicates": 0})

    spool = ResultSpool(tmp_path, max_files=100)
    state = RunnerState(
        summary_sent=True,
        assignment=RunnerAssignment(assignment_version="v1", items=[]),
        assignment_version="v1",
    )
    client = RunnerClient(
        central_url="https://central.example",
        runner_id="r1",
        token="tok",
        transport=httpx.MockTransport(handler),
    )
    async with client:
        await run_one_tick(client=client, spool=spool, state=state, runner_id="r1")

    assert [len(refs) for refs in posted] == [RESULTS_PER_BATCH_MAX, 5]
    assert [ref for refs in posted for ref in refs] == [f"c{n}" for n in range(count)]
    assert spool.load_oldest_first() == []


def test_an_unreadable_spool_file_logs_no_secret_value(tmp_path: Path) -> None:
    # An older runner stored a raw vendor answer of a shape the batch does
    # not take (text), so the error message of the check would quote it.
    bad = _result("c1") | {"result": f"login failed: password={_SECRET}"}
    (tmp_path / "0000000000001-000000-a.json").write_text(
        json.dumps({"runner_id": "r1", "results": [bad]}), encoding="utf-8"
    )
    spool = ResultSpool(tmp_path, max_files=100)

    with capture_logs() as logs:
        assert spool.load_oldest_first() == []

    assert [entry["event"] for entry in logs] == ["runner_spool_unreadable"]
    assert logs[0]["error"] == "ValidationError"
    assert _SECRET not in _log_text(logs)


def test_an_unreadable_stored_command_result_logs_no_secret_value(tmp_path: Path) -> None:
    store = ExecutedCommandStore(tmp_path)
    command_id = str(uuid.uuid4())
    bad = _result("c1") | {"result": f"token {_SECRET}"}
    (tmp_path / f"{command_id}.json").write_text(json.dumps(bad), encoding="utf-8")

    with capture_logs() as logs:
        assert store.load_result(command_id) is None

    assert [entry["event"] for entry in logs] == ["runner_executed_store_unreadable"]
    assert logs[0]["error"] == "ValidationError"
    assert _SECRET not in _log_text(logs)


def test_an_old_long_set_aside_file_still_gives_every_notice(tmp_path: Path) -> None:
    count = RESULTS_PER_BATCH_MAX + 1
    set_aside = tmp_path / "set-aside"
    set_aside.mkdir()
    batch = {"runner_id": "r1", "results": [_result(f"c{n}") for n in range(count)]}
    record = {
        "status": 422,
        "code": "validation_error",
        "set_aside_at": "2026-12-01T00:00:00+00:00",
        "notice_done": False,
        "batch": batch,
    }
    (set_aside / "0000000000001-000000-a.json").write_text(json.dumps(record), encoding="utf-8")
    spool = ResultSpool(tmp_path, max_files=100)

    waiting = spool.waiting_notices()

    assert len(waiting) == 1
    name, notices = waiting[0]
    assert name == "0000000000001-000000-a.json"
    assert [n.check_ref for n in notices] == [f"c{n}" for n in range(count)]
    assert {n.status for n in notices} == {422}
