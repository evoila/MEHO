# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The runner cleans every result and sends at most 1,000 results in one batch.

* A result is cleaned of secret values also when MEHO does not count the
  check (no due time) and for a gateway command, so the retry file, the file
  of run commands and the post never hold a secret value.
* A batch holds at most :data:`~meho_backplane.runner.wire.RESULTS_PER_BATCH_MAX`
  results. The runner splits the results of a tick into batches of that size,
  in order; when a post fails, that batch and the batches after it go into
  the retry spool.
"""

from __future__ import annotations

import json
import uuid
from pathlib import Path

import httpx
import pytest
from pydantic import ValidationError

from meho_backplane.auth.operator import TenantRole
from meho_backplane.runner import executor
from meho_backplane.runner import loop as runner_loop
from meho_backplane.runner.client import RunnerClient
from meho_backplane.runner.executor import execute_command_once, execute_work_item
from meho_backplane.runner.loop import RunnerState, run_one_tick
from meho_backplane.runner.spool import ExecutedCommandStore, ResultSpool
from meho_backplane.runner.wire import (
    RESULTS_PER_BATCH_MAX,
    RunnerAssignment,
    RunnerPrincipal,
    RunnerResult,
    RunnerResultBatch,
    RunnerWorkItem,
)

#: A made-up secret; no test may find it in any output.
_SECRET = "zq-made-up-7f3e9a1c55"


def _item(check_ref: str = "chk-1") -> RunnerWorkItem:
    """A work item of a check MEHO does not count: no due time."""
    return RunnerWorkItem(
        check_ref=check_ref,
        op_id="net.tcp_check",
        product="net",
        handler_ref="meho_backplane.connectors.fake.ops.read",
        safety_level="safe",
        principal=RunnerPrincipal(
            sub="s", tenant_id=uuid.uuid4(), tenant_role=TenantRole.READ_ONLY
        ),
    )


def _use_handler(monkeypatch: pytest.MonkeyPatch, handler: object) -> None:
    handler.__module__ = "meho_backplane.connectors.fake.ops"  # type: ignore[attr-defined]
    monkeypatch.setattr(executor, "import_handler", lambda _ref: handler)


async def _answer_with_secret(_operator: object, _target: object, _params: object) -> object:
    return {"password": _SECRET, "count": 3}


async def _raise_with_secret(_operator: object, _target: object, _params: object) -> object:
    raise RuntimeError(f'body {{"password": "{_SECRET}"}} was refused')


# ---------------------------------------------------------------------------
# Every result is cleaned
# ---------------------------------------------------------------------------


async def test_the_answer_of_a_check_without_a_due_time_is_cleaned(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _use_handler(monkeypatch, _answer_with_secret)

    result = await execute_work_item(_item())

    assert result.status == "ok"
    assert _SECRET not in result.model_dump_json()
    assert isinstance(result.result, dict) and result.result["count"] == 3


async def test_the_error_of_a_check_without_a_due_time_is_cleaned(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _use_handler(monkeypatch, _raise_with_secret)

    result = await execute_work_item(_item())

    assert result.status == "error"
    assert result.error is not None and result.error.startswith("RuntimeError")
    assert _SECRET not in result.model_dump_json()


async def test_an_empty_answer_stays_empty(monkeypatch: pytest.MonkeyPatch) -> None:
    async def empty(_operator: object, _target: object, _params: object) -> object:
        return {}

    _use_handler(monkeypatch, empty)

    result = await execute_work_item(_item())

    assert result.status == "ok"
    assert result.result == {}


async def test_the_file_of_run_commands_holds_no_secret_value(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _use_handler(monkeypatch, _answer_with_secret)
    store = ExecutedCommandStore(tmp_path)
    command_id = str(uuid.uuid4())

    first = await execute_command_once(command_id, _item(), store)
    # A second delivery of the same command sends the stored result again.
    again = await execute_command_once(command_id, _item(), store)

    stored = b"".join(path.read_bytes() for path in tmp_path.rglob("*") if path.is_file())
    assert b'"count":3' in stored, "the result was stored"
    assert _SECRET.encode() not in stored
    assert _SECRET not in first.model_dump_json()
    assert again == first


async def test_the_retry_file_holds_no_secret_value_of_a_check_without_a_due_time(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _use_handler(monkeypatch, _raise_with_secret)
    state = RunnerState(
        summary_sent=True,
        assignment=RunnerAssignment(assignment_version="v1", items=[_item()]),
        assignment_version="v1",
    )

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/assignment"):
            return httpx.Response(304)
        return httpx.Response(503)

    spool = ResultSpool(tmp_path, max_files=100)
    await _run_tick(handler, spool, state)

    spooled = [batch.model_dump_json() for _path, batch in spool.load_oldest_first()]
    assert len(spooled) == 1
    assert _SECRET not in spooled[0]


# ---------------------------------------------------------------------------
# At most 1,000 results in one batch
# ---------------------------------------------------------------------------


def _results(count: int) -> list[RunnerResult]:
    return [
        RunnerResult(result_uid=f"u{n}", check_ref=f"c{n}", op_id="net.tcp_check", status="ok")
        for n in range(count)
    ]


@pytest.mark.parametrize("count", [0, 1, RESULTS_PER_BATCH_MAX])
def test_a_batch_of_up_to_the_most_results_is_valid(count: int) -> None:
    batch = RunnerResultBatch(runner_id="r1", results=_results(count))

    assert len(batch.results) == count


def test_a_batch_of_one_result_too_many_is_refused() -> None:
    with pytest.raises(ValidationError):
        RunnerResultBatch(runner_id="r1", results=_results(RESULTS_PER_BATCH_MAX + 1))


def test_results_that_are_not_a_list_are_refused() -> None:
    with pytest.raises(ValidationError):
        RunnerResultBatch.model_validate({"runner_id": "r1", "results": {"a": 1}})


def _many_items(count: int) -> RunnerAssignment:
    base = _item()
    items = [base.model_copy(update={"check_ref": f"c{n}"}) for n in range(count)]
    return RunnerAssignment(assignment_version="v1", items=items)


async def _fake_execute(item: RunnerWorkItem) -> RunnerResult:
    return RunnerResult(
        result_uid=uuid.uuid4().hex, check_ref=item.check_ref, op_id=item.op_id, status="ok"
    )


async def _run_tick(
    handler: object, spool: ResultSpool, state: RunnerState, *, runner_id: str = "r1"
) -> None:
    client = RunnerClient(
        central_url="https://central.example",
        runner_id=runner_id,
        token="tok",
        transport=httpx.MockTransport(handler),  # type: ignore[arg-type]
    )
    async with client:
        await run_one_tick(client=client, spool=spool, state=state, runner_id=runner_id)


def _refs(body: str) -> list[str]:
    return [entry["check_ref"] for entry in json.loads(body)["results"]]


async def test_a_tick_with_more_results_than_one_batch_posts_them_in_order(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(runner_loop, "execute_work_item", _fake_execute)
    count = 2 * RESULTS_PER_BATCH_MAX + 1
    posted: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/assignment"):
            return httpx.Response(304)
        posted.append(request.content.decode())
        return httpx.Response(200, json={"accepted": 1, "duplicates": 0})

    state = RunnerState(summary_sent=True, assignment=_many_items(count), assignment_version="v1")
    spool = ResultSpool(tmp_path, max_files=100)
    await _run_tick(handler, spool, state)

    assert [len(_refs(body)) for body in posted] == [
        RESULTS_PER_BATCH_MAX,
        RESULTS_PER_BATCH_MAX,
        1,
    ]
    assert [ref for body in posted for ref in _refs(body)] == [f"c{n}" for n in range(count)]
    assert spool.load_oldest_first() == []


async def test_a_failed_post_spools_that_batch_and_the_batches_after_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(runner_loop, "execute_work_item", _fake_execute)
    count = 2 * RESULTS_PER_BATCH_MAX + 1
    posted: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/assignment"):
            return httpx.Response(304)
        posted.append(request.content.decode())
        if len(posted) == 1:
            return httpx.Response(200, json={"accepted": 1, "duplicates": 0})
        return httpx.Response(503)

    state = RunnerState(summary_sent=True, assignment=_many_items(count), assignment_version="v1")
    spool = ResultSpool(tmp_path, max_files=100)
    await _run_tick(handler, spool, state)

    # The first batch went out; the second failed; the third was not tried.
    assert len(posted) == 2
    spooled = [batch for _path, batch in spool.load_oldest_first()]
    assert [len(batch.results) for batch in spooled] == [RESULTS_PER_BATCH_MAX, 1]
    assert [r.check_ref for batch in spooled for r in batch.results] == [
        f"c{n}" for n in range(RESULTS_PER_BATCH_MAX, count)
    ]
