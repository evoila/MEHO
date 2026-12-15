# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""A login MEHO rebuilds from a stored record holds the platform admin fact for a person only.

Two places build a login from what MEHO stored, not from a token
(``tests/cross/test_platform_admin_fact_set_for_a_person_only.py`` names
them):

* the requester of an approved request, rebuilt from the record on its
  approval card (``_requester_operator``);
* the person of a browser subscription, rebuilt from the stored login facts
  (``login_facts_for`` writes them, ``_operator_of`` reads them).

Each test runs the real function. A stored agent, service or runner login
gets no platform admin fact, also when its record says ``platform_admin``;
a stored person keeps it.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime

import pytest

from meho_backplane.auth.operator import Operator, PrincipalKind, TenantRole
from meho_backplane.operations.secondary_target_policy import _Requester, _requester_operator
from meho_backplane.web_push.models import PushSubscription
from meho_backplane.web_push.recipients import _operator_of, login_facts_for

_TENANT = uuid.UUID("5e5e5e5e-0000-4000-8000-000000000001")
_MACHINE_KINDS = [PrincipalKind.AGENT, PrincipalKind.SERVICE, PrincipalKind.RUNNER]


def _rebuilt_requester(kind: PrincipalKind) -> Operator:
    requester = _Requester(tenant_id=_TENANT, sub="requester-1", act=None, subject=None)
    record = {
        "tenant_role": "tenant_admin",
        "principal_kind": kind.value,
        "platform_admin": True,
        "client_id": None,
        "mcp_profile": None,
    }
    return _requester_operator(requester, record)


@pytest.mark.parametrize("kind", _MACHINE_KINDS, ids=lambda kind: kind.value)
def test_a_stored_machine_requester_gets_no_platform_admin_fact(kind: PrincipalKind) -> None:
    rebuilt = _rebuilt_requester(kind)

    assert rebuilt.principal_kind is kind
    assert rebuilt.platform_admin is False


def test_a_stored_person_requester_keeps_the_platform_admin_fact() -> None:
    assert _rebuilt_requester(PrincipalKind.USER).platform_admin is True


def _push_recipient(kind: PrincipalKind) -> Operator | None:
    """The login facts of a login with the fact, stored on a subscription and read back."""
    login = Operator(
        sub="login-1",
        raw_jwt="<test-raw-jwt>",
        tenant_id=_TENANT,
        tenant_role=TenantRole.TENANT_ADMIN,
    ).model_copy(update={"principal_kind": kind, "platform_admin": True})
    facts = login_facts_for(login)
    row = PushSubscription(
        operator_sub=login.sub,
        tenant_id=_TENANT,
        endpoint="https://push.example.invalid/one",
        p256dh="key",
        auth="auth",
        created_at=datetime.now(UTC),
        facts_read_at=datetime.now(UTC),
        tenant_role=facts.tenant_role,
        approver=facts.approver,
        self_approver=facts.self_approver,
        platform_admin=facts.platform_admin,
    )
    return _operator_of(row)


@pytest.mark.parametrize("kind", _MACHINE_KINDS, ids=lambda kind: kind.value)
def test_a_machine_login_stores_no_push_recipient_with_the_fact(kind: PrincipalKind) -> None:
    recipient = _push_recipient(kind)

    assert recipient is None or recipient.platform_admin is False


def test_a_person_stores_a_push_recipient_with_the_fact() -> None:
    recipient = _push_recipient(PrincipalKind.USER)

    assert recipient is not None
    assert recipient.platform_admin is True
