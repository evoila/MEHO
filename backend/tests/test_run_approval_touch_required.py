# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""A run approval list with a dangerous entry needs a passkey touch (#6220).

With ``APPROVAL_PRESENCE_TOUCH=required``:

* A list that holds a ``dangerous`` entry is approved only with a passkey
  touch made for that list. Without it the approve is refused and the list
  stays pending.
* A list with only ``safe`` and ``caution`` entries needs no touch.
* ``off`` and ``observe`` change nothing.
* The touch binds the run approval id and the ordered entry list: a list
  that changed after the touch started is refused, and so is a touch with
  another nonce, of another person, of another list, of an approval
  request, or one that was already used.
* Another tenant sees nothing and uses nothing.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import event, select, update
from sqlalchemy.orm import ORMExecuteState, Session

from meho_backplane.auth.operator import PrincipalKind
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import ApprovalPresenceChallenge, RunApproval
from meho_backplane.operations import run_approval_touch, run_approvals
from meho_backplane.operations.approval_presence import TouchChallengeError, use_touch
from meho_backplane.operations.run_approval_schemas import RunApprovalCreate, RunApprovalEntry
from meho_backplane.operations.run_approval_touch import (
    RUN_BINDING_ALGORITHM,
    compute_run_binding_hash,
    entry_list_hash,
    run_touch_subject,
    use_run_touch,
)
from meho_backplane.operations.run_approvals import (
    RunApprovalGroupError,
    RunApprovalNotFoundError,
    RunApprovalService,
    RunApprovalTouchRequiredError,
    RunTouchProof,
)
from meho_backplane.settings import get_settings
from tests.test_run_approvals import (
    _CONNECTOR,
    _DANGEROUS_OP,
    _RUN,
    _TENANT_A,
    _TENANT_B,
    _WRITE_OP,
    _descriptors,
    _known_person_behind,
    _operator,
    _person,
    _settings_env,
    _store_policy,
)

__all__ = ["_descriptors", "_known_person_behind", "_settings_env"]


@pytest.fixture(autouse=True)
def _required(_settings_env: None, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("APPROVAL_PRESENCE_TOUCH", "required")
    get_settings.cache_clear()


async def _pending(*op_ids: str, tenant_id: uuid.UUID = _TENANT_A) -> uuid.UUID:
    entries = [RunApprovalEntry(connector_id=_CONNECTOR, op_id=op_id) for op_id in op_ids]
    payload = RunApprovalCreate(work_ref=_RUN, entries=entries, reason="one run")
    read = await RunApprovalService().request(_operator(tenant_id=tenant_id), payload)
    return read.id


async def _start(run_approval_id: uuid.UUID) -> ApprovalPresenceChallenge:
    challenge = await RunApprovalService().start_touch(
        _person(), run_approval_id, channel="web", session_kind="console"
    )
    assert challenge is not None
    return challenge


async def _row(run_approval_id: uuid.UUID) -> RunApproval:
    async with get_sessionmaker()() as session:
        row = await session.get(RunApproval, run_approval_id)
        assert row is not None
        return row


async def _challenge(challenge_id: uuid.UUID) -> ApprovalPresenceChallenge:
    async with get_sessionmaker()() as session:
        row = await session.get(ApprovalPresenceChallenge, challenge_id)
        assert row is not None
        return row


def _proof(challenge: ApprovalPresenceChallenge, nonce: str | None = None) -> RunTouchProof:
    return RunTouchProof(challenge_id=challenge.id, nonce=nonce or challenge.binding_hash)


@pytest.mark.asyncio
async def test_a_list_with_a_dangerous_entry_needs_the_touch_and_stays_pending() -> None:
    run_approval_id = await _pending(_WRITE_OP, _DANGEROUS_OP)

    with pytest.raises(RunApprovalTouchRequiredError) as refused:
        await RunApprovalService().approve(_person(), run_approval_id)

    assert refused.value.touch_url == f"/ui/run-approvals/{run_approval_id}"
    assert "passkey touch" in refused.value.message
    assert (await _row(run_approval_id)).approved_at is None


@pytest.mark.asyncio
async def test_a_list_with_only_caution_entries_needs_no_touch() -> None:
    run_approval_id = await _pending(_WRITE_OP)

    challenge = await RunApprovalService().start_touch(
        _person(), run_approval_id, channel="cli_link", session_kind="cli"
    )
    approved = await RunApprovalService().approve(_person(), run_approval_id)

    assert challenge is None
    assert approved.status == "approved"


@pytest.mark.asyncio
@pytest.mark.parametrize("mode", ["off", "observe"])
async def test_off_and_observe_change_nothing(mode: str, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("APPROVAL_PRESENCE_TOUCH", mode)
    get_settings.cache_clear()
    run_approval_id = await _pending(_DANGEROUS_OP)

    assert (
        await RunApprovalService().start_touch(
            _person(), run_approval_id, channel="web", session_kind="console"
        )
        is None
    )
    approved = await RunApprovalService().approve(_person(), run_approval_id)
    assert approved.status == "approved"


@pytest.mark.asyncio
async def test_a_good_touch_approves_and_its_challenge_is_used_once() -> None:
    run_approval_id = await _pending(_WRITE_OP, _DANGEROUS_OP)
    challenge = await _start(run_approval_id)

    approved = await RunApprovalService().approve(
        _person(), run_approval_id, touch=_proof(challenge)
    )

    assert approved.status == "approved"
    used = await _challenge(challenge.id)
    assert used.used_at is not None
    assert used.request_ids == [run_touch_subject(run_approval_id)]
    assert used.card_hash == entry_list_hash((await _row(run_approval_id)).entries)


@pytest.mark.asyncio
async def test_the_challenge_binds_the_run_approval_id_and_the_ordered_entry_list() -> None:
    run_approval_id = await _pending(_WRITE_OP, _DANGEROUS_OP)
    challenge = await _start(run_approval_id)
    row = await _row(run_approval_id)

    assert challenge.binding_hash == compute_run_binding_hash(
        row.tenant_id,
        run_approval_id,
        entries_hash=entry_list_hash(row.entries),
        server_random=challenge.server_random,
    )
    # Another order of the same entries gives another hash.
    assert entry_list_hash(list(reversed(row.entries))) != entry_list_hash(row.entries)
    assert RUN_BINDING_ALGORITHM.endswith("-v1")


async def _change_entries(run_approval_id: uuid.UUID, entries: list[dict[str, object]]) -> None:
    async with get_sessionmaker()() as session, session.begin():
        await session.execute(
            update(RunApproval).where(RunApproval.id == run_approval_id).values(entries=entries)
        )


@pytest.mark.asyncio
@pytest.mark.parametrize("change", ["reordered", "dropped", "added"])
async def test_a_list_that_changed_after_the_touch_started_is_refused(change: str) -> None:
    run_approval_id = await _pending(_WRITE_OP, _DANGEROUS_OP)
    challenge = await _start(run_approval_id)
    entries = list((await _row(run_approval_id)).entries)
    changed = {
        "reordered": list(reversed(entries)),
        "dropped": entries[1:],
        "added": [*entries, {"connector_id": _CONNECTOR, "op_id": _DANGEROUS_OP}],
    }[change]
    await _change_entries(run_approval_id, changed)

    with pytest.raises(RunApprovalTouchRequiredError) as refused:
        await RunApprovalService().approve(_person(), run_approval_id, touch=_proof(challenge))

    assert "changed" in refused.value.message
    assert (await _row(run_approval_id)).approved_at is None
    assert (await _challenge(challenge.id)).used_at is None


@pytest.mark.asyncio
async def test_a_touch_with_another_nonce_is_refused() -> None:
    run_approval_id = await _pending(_DANGEROUS_OP)
    challenge = await _start(run_approval_id)

    with pytest.raises(RunApprovalTouchRequiredError):
        await RunApprovalService().approve(
            _person(), run_approval_id, touch=_proof(challenge, nonce="0" * 64)
        )
    assert (await _row(run_approval_id)).approved_at is None


@pytest.mark.asyncio
async def test_a_used_touch_does_not_count_a_second_time() -> None:
    run_approval_id = await _pending(_DANGEROUS_OP)
    challenge = await _start(run_approval_id)
    await RunApprovalService().approve(_person(), run_approval_id, touch=_proof(challenge))

    async with get_sessionmaker()() as session:
        with pytest.raises(TouchChallengeError) as refused:
            await use_run_touch(
                session,
                challenge.id,
                operator=_person(),
                nonce=challenge.binding_hash,
                row=await _row(run_approval_id),
            )
    assert refused.value.reason == "used"


@pytest.mark.asyncio
async def test_an_ended_touch_is_refused() -> None:
    run_approval_id = await _pending(_DANGEROUS_OP)
    challenge = await _start(run_approval_id)
    async with get_sessionmaker()() as session, session.begin():
        await session.execute(
            update(ApprovalPresenceChallenge)
            .where(ApprovalPresenceChallenge.id == challenge.id)
            .values(expires_at=datetime.now(UTC) - timedelta(seconds=1))
        )

    with pytest.raises(RunApprovalTouchRequiredError) as refused:
        await RunApprovalService().approve(_person(), run_approval_id, touch=_proof(challenge))
    assert "too long" in refused.value.message


@pytest.mark.asyncio
async def test_a_touch_of_another_person_is_refused() -> None:
    run_approval_id = await _pending(_DANGEROUS_OP)
    challenge = await _start(run_approval_id)
    other = _operator(sub="other-person", kind=PrincipalKind.USER)

    with pytest.raises(RunApprovalTouchRequiredError):
        await RunApprovalService().approve(other, run_approval_id, touch=_proof(challenge))
    assert (await _row(run_approval_id)).approved_at is None
    assert (await _challenge(challenge.id)).used_at is None


@pytest.mark.asyncio
async def test_a_touch_of_another_list_is_refused() -> None:
    first = await _pending(_DANGEROUS_OP)
    challenge = await _start(first)
    await RunApprovalService().end(_operator(), first)
    payload = RunApprovalCreate(
        work_ref="run-0002",
        entries=[RunApprovalEntry(connector_id=_CONNECTOR, op_id=_DANGEROUS_OP)],
        reason="another run",
    )
    second = (await RunApprovalService().request(_operator(), payload)).id

    with pytest.raises(RunApprovalTouchRequiredError):
        await RunApprovalService().approve(_person(), second, touch=_proof(challenge))
    assert (await _row(second)).approved_at is None


@pytest.mark.asyncio
async def test_a_touch_of_an_approval_request_does_not_approve_a_run_and_back() -> None:
    run_approval_id = await _pending(_DANGEROUS_OP)
    run_challenge = await _start(run_approval_id)
    now = datetime.now(UTC)
    request_challenge = ApprovalPresenceChallenge(
        id=uuid.uuid4(),
        tenant_id=run_challenge.tenant_id,
        approver_sub=run_challenge.approver_sub,
        request_ids=[str(uuid.uuid4())],
        binding_hash="b" * 64,
        server_random="0" * 64,
        card_hash="c" * 64,
        match_code="ABCDEF",
        created_at=now,
        expires_at=now + timedelta(minutes=2),
        channel="web",
        session_kind="console",
    )
    async with get_sessionmaker()() as session, session.begin():
        session.add(request_challenge)

    with pytest.raises(RunApprovalTouchRequiredError):
        await RunApprovalService().approve(
            _person(), run_approval_id, touch=_proof(request_challenge)
        )
    # The touch of a run never approves an approval request either: it is refused, not a crash.
    async with get_sessionmaker()() as session:
        with pytest.raises(TouchChallengeError) as refused:
            await use_touch(
                session, run_challenge.id, operator=_person(), nonce=run_challenge.binding_hash
            )
    assert refused.value.reason == "request_changed"


@pytest.mark.asyncio
async def test_another_tenant_gets_no_touch_and_cannot_use_one() -> None:
    run_approval_id = await _pending(_DANGEROUS_OP)
    challenge = await _start(run_approval_id)
    same_sub_other_tenant = _person(tenant_id=_TENANT_B)

    with pytest.raises(RunApprovalNotFoundError):
        await RunApprovalService().start_touch(
            same_sub_other_tenant, run_approval_id, channel="web", session_kind="console"
        )
    with pytest.raises(RunApprovalNotFoundError):
        await RunApprovalService().approve(
            same_sub_other_tenant, run_approval_id, touch=_proof(challenge)
        )
    # A list of tenant B with the same entries cannot use the touch of tenant A.
    other_list = await _pending(_DANGEROUS_OP, tenant_id=_TENANT_B)
    with pytest.raises(RunApprovalTouchRequiredError):
        await RunApprovalService().approve(
            same_sub_other_tenant, other_list, touch=_proof(challenge)
        )
    assert (await _row(run_approval_id)).approved_at is None
    assert (await _row(other_list)).approved_at is None
    assert (await _challenge(challenge.id)).used_at is None


@pytest.mark.asyncio
async def test_a_person_who_may_not_approve_gets_no_touch() -> None:
    await _store_policy("policy: v1\napprovals:\n  levels:\n    dangerous: Admin\n")
    run_approval_id = await _pending(_DANGEROUS_OP)

    with pytest.raises(RunApprovalGroupError):
        await RunApprovalService().start_touch(
            _person(), run_approval_id, channel="web", session_kind="console"
        )
    async with get_sessionmaker()() as session:
        rows = (await session.scalars(select(ApprovalPresenceChallenge))).all()
    assert rows == []


@pytest.mark.asyncio
async def test_the_approve_locks_and_reads_the_row_again_before_it_checks_the_list(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The lock comes before the approve rule and the touch check read the entries.

    So an edit of the list that commits while the approve runs cannot slip
    in between the check and the write (the race itself needs Postgres:
    ``tests/integration/test_run_approval_entry_edit_race_pg.py``).
    """
    run_approval_id = await _pending(_WRITE_OP, _DANGEROUS_OP)
    challenge = await _start(run_approval_id)
    steps: list[str] = []

    def _record(orm_execute_state: ORMExecuteState) -> None:
        statement = orm_execute_state.statement
        if (
            orm_execute_state.is_select
            and orm_execute_state.bind_mapper is not None
            and orm_execute_state.bind_mapper.class_ is RunApproval
            and getattr(statement, "_for_update_arg", None) is not None
        ):
            fresh = statement.get_execution_options().get("populate_existing") is True
            steps.append("lock and read again" if fresh else "lock")

    check, use = run_approvals._check_may_decide, run_approval_touch.use_run_touch

    async def _check(*args: object, **kwargs: object) -> object:
        steps.append("check")
        return await check(*args, **kwargs)  # type: ignore[arg-type]

    async def _use(*args: object, **kwargs: object) -> object:
        steps.append("touch")
        return await use(*args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(run_approvals, "_check_may_decide", _check)
    monkeypatch.setattr(run_approval_touch, "use_run_touch", _use)
    event.listen(Session, "do_orm_execute", _record)
    try:
        approved = await RunApprovalService().approve(
            _person(), run_approval_id, touch=_proof(challenge)
        )
    finally:
        event.remove(Session, "do_orm_execute", _record)

    assert approved.status == "approved"
    assert steps[:3] == ["lock and read again", "check", "touch"], steps
