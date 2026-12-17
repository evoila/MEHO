# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The passkey touch of a run approval in the web console (#6220).

With ``APPROVAL_PRESENCE_TOUCH=required``, Approve on a run approval list
with a ``dangerous`` entry shows the match code and "Touch to approve". The
person goes to Keycloak and comes back; the next step of the console
approves only with a good touch, only for the session that started it, and
only while the entry list is the one the touch named. A list with only
``caution`` entries is approved at once, as before.

The tests use a fake Keycloak, as :mod:`tests.test_ui_approvals_touch` does.
"""

from __future__ import annotations

import asyncio
import re
import time
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from typing import Any
from unittest.mock import AsyncMock, patch
from urllib.parse import parse_qs, urlparse

import pytest
import respx
from sqlalchemy import select, update

from meho_backplane.auth.operator import Operator, TenantRole
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import (
    ApprovalPresenceChallenge,
    AuditLog,
    EndpointDescriptor,
    RunApproval,
)
from meho_backplane.operations.run_approval_touch import RUN_BINDING_ALGORITHM, run_touch_subject
from meho_backplane.settings import get_settings
from meho_backplane.ui.auth.routes import SESSION_COOKIE_NAME
from meho_backplane.ui.csrf import CSRF_HEADER_NAME
from meho_backplane.ui.routes.approvals.step_limit import STEP_REFUSED_HEADER
from tests._confirmed_facts import confirmed_facts
from tests._console_app import console_app_guard
from tests._people_behind_helpers import give_service_a_known_person
from tests._runner_enroll_fakes import BrokenValkey
from tests.conftest import make_rsa_keypair, mint_token, public_jwks
from tests.test_ui_approvals import (
    _HX_HEADERS,
    _RESOLVE_OPERATOR,
    _REVIEWER_SUB,
    _TENANT_A,
    _TENANT_B,
    _bff_env,
    _csrf_token,
    _operator,
    _seed_session_sync,
    _seed_tenant,
)
from tests.test_ui_approvals_touch import (
    _VERIFY_TOKEN,
    _client,
    _finish_address,
    _patch_token_endpoint,
)
from tests.test_ui_auth_flow import _AUTHORIZATION_ENDPOINT, _mock_oidc_metadata

__all__ = ["_bff_env", "console_app_guard"]

_SERVICE = "svc-run-touch"
_CONNECTOR = "vmware-rest-9.0"
_CAUTION_OP = "POST:/vcenter/vm"
_DANGEROUS_OP = "POST:/vcenter/vm/{vm}/power?action=reset"
_LIFT_TOKEN = "meho_backplane.ui.routes.connectors.operator.verify_access_token_with_refresh"


@pytest.fixture(autouse=True)
def _required(_bff_env: None, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("APPROVAL_PRESENCE_TOUCH", "required")
    get_settings.cache_clear()


def _run(coro: Any) -> Any:
    return asyncio.run(coro)


async def _seed_descriptors() -> None:
    async with get_sessionmaker()() as session, session.begin():
        for op_id, level in ((_CAUTION_OP, "caution"), (_DANGEROUS_OP, "dangerous")):
            session.add(
                EndpointDescriptor(
                    product="vmware",
                    version="9.0",
                    impl_id="vmware-rest",
                    op_id=op_id,
                    method="POST",
                    source_kind="ingested",
                    safety_level=level,
                    requires_approval=False,
                    parameter_schema={},
                    tenant_id=None,
                    **confirmed_facts("POST"),
                )
            )


def _seed_run_approval(*op_ids: str, tenant_id: uuid.UUID = _TENANT_A) -> uuid.UUID:
    now = datetime.now(UTC)
    row = RunApproval(
        tenant_id=tenant_id,
        principal_sub=_SERVICE,
        work_ref=f"run-{uuid.uuid4().hex[:8]}",
        entries=[{"connector_id": _CONNECTOR, "op_id": op_id} for op_id in op_ids],
        reason="one run",
        requested_at=now,
        expires_at=now + timedelta(hours=1),
    )

    async def _do() -> uuid.UUID:
        async with get_sessionmaker()() as session, session.begin():
            session.add(row)
        return row.id

    return _run(_do())


def _stored(run_approval_id: uuid.UUID) -> RunApproval:
    async def _do() -> RunApproval:
        async with get_sessionmaker()() as session:
            row = await session.get(RunApproval, run_approval_id)
            assert row is not None
            return row

    return _run(_do())


def _challenges() -> list[ApprovalPresenceChallenge]:
    async def _do() -> list[ApprovalPresenceChallenge]:
        async with get_sessionmaker()() as session:
            rows = await session.scalars(
                select(ApprovalPresenceChallenge).order_by(ApprovalPresenceChallenge.created_at)
            )
            return list(rows)

    return _run(_do())


def _approve_audit_auth() -> list[dict[str, Any]]:
    async def _do() -> list[dict[str, Any]]:
        async with get_sessionmaker()() as session:
            rows = (await session.scalars(select(AuditLog))).all()
        return [
            row.payload["approval_auth"]
            for row in rows
            if row.payload.get("op_id") == "run_approval.approve"
            and row.payload.get("approval_auth")
        ]

    return _run(_do())


class _RunTouch:
    """One run approval touch in progress, in one console session."""

    def __init__(self, *op_ids: str, sub: str = _REVIEWER_SUB) -> None:
        _seed_tenant(_TENANT_A, "tenant-a")
        _run(_seed_descriptors())
        _run(give_service_a_known_person(_TENANT_A, _SERVICE))
        self.key = make_rsa_keypair("run-touch-kid")
        self.run_id = _seed_run_approval(*(op_ids or (_CAUTION_OP, _DANGEROUS_OP)))
        self.session_id = _seed_session_sync(tenant_id=_TENANT_A, operator_sub=sub)
        self.csrf = _csrf_token(self.session_id)
        self.operator: Operator = _operator(
            tenant_id=_TENANT_A, sub=sub, role=TenantRole.TENANT_ADMIN
        ).model_copy(update={"web_session": True})
        self.client = _client(self.session_id)
        self.query: dict[str, list[str]] = {}

    @contextmanager
    def signed_in(self) -> Iterator[None]:
        async def _verify(decrypted: Any, **_kwargs: Any) -> tuple[Any, Operator]:
            return decrypted, self.operator

        with (
            respx.mock(assert_all_called=False) as router,
            patch(_RESOLVE_OPERATOR, new_callable=AsyncMock, return_value=self.operator),
            patch(_VERIFY_TOKEN, new=_verify),
            patch(_LIFT_TOKEN, new=_verify),
        ):
            _mock_oidc_metadata(router, jwks=public_jwks(self.key))
            yield

    def approve(self) -> Any:
        with self.signed_in():
            return self.client.post(
                f"/ui/run-approvals/{self.run_id}/approve",
                headers={**_HX_HEADERS, CSRF_HEADER_NAME: self.csrf},
            )

    def start(self, challenge_id: object) -> Any:
        with self.signed_in():
            response = self.client.post(
                f"/ui/run-approvals/{self.run_id}/touch/start",
                data={"challenge_id": str(challenge_id)},
                headers={**_HX_HEADERS, CSRF_HEADER_NAME: self.csrf},
            )
        location = response.headers.get("HX-Redirect")
        if location:
            self.query = parse_qs(urlparse(location).query)
        return response

    def begin(self) -> ApprovalPresenceChallenge:
        card = self.approve()
        assert card.status_code == 200, card.text
        assert "data-run-approval-touch" in card.text, card.text
        challenge = _challenges()[-1]
        started = self.start(challenge.id)
        assert started.status_code == 204, started.text
        assert started.headers["HX-Redirect"].startswith(_AUTHORIZATION_ENDPOINT)
        return challenge

    def id_token(self, challenge: ApprovalPresenceChallenge, **changes: Any) -> str:
        claims: dict[str, Any] = {
            "nonce": challenge.binding_hash,
            "acr": "meho-touch",
            "amr": ["hwk"],
            "auth_time": int(time.time()),
            "azp": "meho-web",
            **changes,
        }
        return mint_token(
            self.key, sub=_REVIEWER_SUB, audience="meho-web", expires_in=300, extra_claims=claims
        )

    def back(self, monkeypatch: pytest.MonkeyPatch, id_token: str) -> Any:
        _patch_token_endpoint(
            monkeypatch,
            {
                "access_token": "touch-access-token",
                "expires_in": 60,
                "token_type": "Bearer",
                "id_token": id_token,
            },
        )
        self.client.cookies.delete(SESSION_COOKIE_NAME)
        state = self.query["state"][0]
        with self.signed_in():
            return self.client.get(f"/ui/auth/callback?code=touch-code&state={state}")

    def finish(self, page: Any, *, session_id: uuid.UUID | None = None) -> Any:
        self.client.cookies.set(SESSION_COOKIE_NAME, str(session_id or self.session_id))
        with self.signed_in():
            return self.client.get(_finish_address(page.text))


def _match_code(text: str) -> str:
    found = re.search(r"data-run-approval-match-code>([^<]+)<", text)
    assert found is not None, text
    return found.group(1)


def test_approve_of_a_list_with_a_dangerous_entry_shows_the_touch_and_approves_nothing() -> None:
    touch = _RunTouch()

    card = touch.approve()

    assert card.status_code == 200, card.text
    assert "data-run-approval-touch-start" in card.text
    assert "data-run-approval-approve" not in card.text
    challenges = _challenges()
    assert len(challenges) == 1
    assert challenges[0].request_ids == [run_touch_subject(touch.run_id)]
    assert _match_code(card.text) == challenges[0].match_code
    assert _stored(touch.run_id).approved_at is None


def test_approve_of_a_list_with_only_caution_entries_needs_no_touch() -> None:
    touch = _RunTouch(_CAUTION_OP)

    answer = touch.approve()

    assert answer.status_code == 200, answer.text
    assert 'data-run-approval-done="approved"' in answer.text, answer.text
    assert _challenges() == []
    assert _stored(touch.run_id).approved_by_sub == _REVIEWER_SUB


def test_a_good_touch_approves_and_the_audit_row_names_the_touch(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    touch = _RunTouch()
    challenge = touch.begin()
    assert touch.query["nonce"] == [challenge.binding_hash]
    assert touch.query["acr_values"] == ["meho-touch"]

    page = touch.back(monkeypatch, touch.id_token(challenge))
    assert page.status_code == 200, page.text
    assert f"/ui/run-approvals/{touch.run_id}/touch/finish?state=" in page.text
    done = touch.finish(page)

    assert done.status_code == 302, done.text
    assert done.headers["location"] == f"/ui/run-approvals/{touch.run_id}?approved=1"
    assert _stored(touch.run_id).approved_by_sub == _REVIEWER_SUB
    [auth] = _approve_audit_auth()
    assert auth["method"] == "passkey_touch"
    assert auth["binding"]["algorithm"] == RUN_BINDING_ALGORITHM
    assert auth["binding"]["request_ids"] == [run_touch_subject(touch.run_id)]
    assert auth["presence"]["acr"] == "meho-touch"
    assert _challenges()[0].used_at is not None


def test_a_list_that_changed_after_the_touch_started_is_not_approved(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    touch = _RunTouch()
    challenge = touch.begin()
    page = touch.back(monkeypatch, touch.id_token(challenge))

    async def _change() -> None:
        async with get_sessionmaker()() as session, session.begin():
            await session.execute(
                update(RunApproval)
                .where(RunApproval.id == touch.run_id)
                .values(entries=[{"connector_id": _CONNECTOR, "op_id": _DANGEROUS_OP}])
            )

    _run(_change())
    done = touch.finish(page)

    assert done.status_code == 200, done.text
    assert "data-run-approval-error" in done.text
    assert "changed" in done.text
    assert _stored(touch.run_id).approved_at is None
    assert _challenges()[0].used_at is None


def test_a_touch_with_another_nonce_approves_nothing(monkeypatch: pytest.MonkeyPatch) -> None:
    touch = _RunTouch()
    challenge = touch.begin()

    page = touch.back(monkeypatch, touch.id_token(challenge, nonce="0" * 64))
    done = touch.finish(page)

    assert done.status_code == 200, done.text
    assert "did not succeed" in done.text
    assert _stored(touch.run_id).approved_at is None


def test_the_next_step_in_another_console_session_approves_nothing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    touch = _RunTouch()
    challenge = touch.begin()
    page = touch.back(monkeypatch, touch.id_token(challenge))
    other_session = _seed_session_sync(tenant_id=_TENANT_A, operator_sub=_REVIEWER_SUB)

    done = touch.finish(page, session_id=other_session)

    assert done.status_code == 403, done.text
    assert _stored(touch.run_id).approved_at is None


def test_a_run_touch_cannot_be_finished_on_the_page_of_a_request(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    touch = _RunTouch()
    challenge = touch.begin()
    page = touch.back(monkeypatch, touch.id_token(challenge))
    address = _finish_address(page.text).replace(
        f"/ui/run-approvals/{touch.run_id}", f"/ui/approvals/{touch.run_id}"
    )

    touch.client.cookies.set(SESSION_COOKIE_NAME, str(touch.session_id))
    with touch.signed_in():
        done = touch.client.get(address)

    assert done.status_code == 400, done.text
    assert _stored(touch.run_id).approved_at is None


def test_the_link_of_the_command_line_shows_the_card_only_to_its_person() -> None:
    touch = _RunTouch()
    touch.approve()
    challenge = _challenges()[-1]

    with touch.signed_in():
        own = touch.client.get(f"/ui/run-approvals/{touch.run_id}?challenge={challenge.id}")
    assert own.status_code == 200, own.text
    assert _match_code(own.text) == challenge.match_code

    # Another Admin of the tenant, in their own console session.
    touch.operator = touch.operator.model_copy(update={"sub": "another-admin"})
    touch.client = _client(_seed_session_sync(tenant_id=_TENANT_A, operator_sub="another-admin"))
    with touch.signed_in():
        other = touch.client.get(f"/ui/run-approvals/{touch.run_id}?challenge={challenge.id}")
    assert other.status_code == 200, other.text
    assert "data-run-approval-touch-start" not in other.text


def test_the_start_with_a_challenge_of_another_list_starts_no_touch() -> None:
    touch = _RunTouch()
    touch.approve()
    other_list = _seed_run_approval(_DANGEROUS_OP)
    with touch.signed_in():
        touch.client.post(
            f"/ui/run-approvals/{other_list}/approve",
            headers={**_HX_HEADERS, CSRF_HEADER_NAME: touch.csrf},
        )
    other_challenge = _challenges()[-1]

    started = touch.start(other_challenge.id)

    assert started.status_code == 200, started.text
    assert "HX-Redirect" not in started.headers
    assert "data-run-approval-error" in started.text


def test_another_tenant_sees_no_touch_card() -> None:
    touch = _RunTouch()
    _seed_tenant(_TENANT_B, "tenant-b")
    foreign = _seed_run_approval(_DANGEROUS_OP, tenant_id=_TENANT_B)

    with touch.signed_in():
        answer = touch.client.post(
            f"/ui/run-approvals/{foreign}/approve",
            headers={**_HX_HEADERS, CSRF_HEADER_NAME: touch.csrf},
        )

    assert answer.status_code == 404, answer.text
    assert _challenges() == []


def test_approve_over_the_touch_limit_makes_no_new_challenge(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("APPROVAL_TOUCH_START_LIMIT", "2")
    get_settings.cache_clear()
    touch = _RunTouch()

    assert touch.approve().status_code == 200
    assert touch.approve().status_code == 200
    refused = [touch.approve() for _ in range(3)]

    for answer in refused:
        assert answer.status_code == 429, answer.text
        assert answer.headers[STEP_REFUSED_HEADER] == "1"
        assert int(answer.headers["Retry-After"]) > 0
        assert "data-run-approval-touch-start" not in answer.text
    # Only the two counted clicks made a challenge row.
    assert len(_challenges()) == 2
    assert _stored(touch.run_id).approved_at is None


def test_approve_when_meho_cannot_count_makes_no_challenge(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    touch = _RunTouch()
    monkeypatch.setattr(
        "meho_backplane.operations.approval_rate_limit.get_broadcast_client",
        lambda: BrokenValkey(),
    )

    answers = [touch.approve() for _ in range(2)]

    for answer in answers:
        assert answer.status_code == 503, answer.text
        assert answer.headers[STEP_REFUSED_HEADER] == "1"
        assert "data-run-approval-touch-start" not in answer.text
    assert _challenges() == []
    assert _stored(touch.run_id).approved_at is None


def test_approve_of_a_list_with_only_caution_entries_counts_no_touch_start(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    touch = _RunTouch(_CAUTION_OP)
    # A list that needs no touch starts none, so a counter that is away
    # does not stop its approve.
    monkeypatch.setattr(
        "meho_backplane.operations.approval_rate_limit.get_broadcast_client",
        lambda: BrokenValkey(),
    )

    answer = touch.approve()

    assert answer.status_code == 200, answer.text
    assert 'data-run-approval-done="approved"' in answer.text, answer.text
    assert _challenges() == []
