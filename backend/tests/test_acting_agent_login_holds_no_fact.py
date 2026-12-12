# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The login of a hosted agent never holds the platform admin fact.

When a hosted agent acts for a caller, the checks of the agent's grants use
a copy of the caller's login with the agent's ``sub`` and the kind
``agent`` (:func:`~meho_backplane.auth.delegation.acting_agent_login`). The
platform admin fact counts for a person only, so the copy never holds it.

The test takes the path where the caller's own login comes in: a person
who is a platform admin re-runs, with their own signed token, an approved
request that a hosted agent run made (``POST /api/v1/approvals/{id}/rerun``).
Every login of the acting agent that the checks see is kind ``agent``
without the fact, and the answer is the one a plain Admin gets.
"""

from __future__ import annotations

from typing import Any

import httpx
import pytest

from meho_backplane.auth.delegation import acting_agent_login, delegated_operator
from meho_backplane.auth.operator import Operator, PrincipalKind, TenantRole
from meho_backplane.operations import decide_call as decide_call_module
from tests._oidc_jwt_helpers import mint_token
from tests.test_agent_grant_required import _grant
from tests.test_approved_run_rights import (
    _OP,
    _TENANT,
    _park_and_fail_first_run,
    _person,
    _required_settings_env,
    _reset_state,
    client,
    op,
    stub_embedding_service,
    switch,
)
from tests.test_approved_run_rights_cases import _register_agent_login
from tests.test_approved_run_rights_hosted import _hosted_run

__all__ = [
    "_required_settings_env",
    "_reset_state",
    "client",
    "op",
    "stub_embedding_service",
    "switch",
]

#: Every login of an acting agent the checks saw: (kind, platform admin fact).
_AGENT_LOGINS: list[tuple[str, bool]] = []


@pytest.fixture(autouse=True)
def _record_agent_logins(monkeypatch: pytest.MonkeyPatch) -> None:
    """Record the agent logins the checks get; the checks run unchanged."""
    real = decide_call_module._agents

    def _agents(operator: Operator, actor_sub: str | None) -> list[Operator]:
        found = real(operator, actor_sub)
        _AGENT_LOGINS.extend((a.principal_kind.value, a.platform_admin) for a in found)
        return found

    monkeypatch.setattr(decide_call_module, "_agents", _agents)
    _AGENT_LOGINS.clear()


def test_the_login_of_an_acting_agent_holds_no_fact() -> None:
    person = _person("person-1", TenantRole.TENANT_ADMIN).model_copy(
        update={"platform_admin": True}
    )

    agent = acting_agent_login(person, "agent:made-up")

    assert (agent.sub, agent.client_id) == ("agent:made-up", "agent:made-up")
    assert agent.principal_kind is PrincipalKind.AGENT
    assert agent.platform_admin is False


@pytest.mark.parametrize("platform_admin", [True, False], ids=["platform_admin", "plain_admin"])
@pytest.mark.usefixtures("op")
async def test_a_rerun_with_the_own_login_gives_the_agent_no_fact(
    switch: str, client: tuple[httpx.AsyncClient, Any], platform_admin: bool
) -> None:
    del switch
    await _register_agent_login()
    await _grant(_OP, "needs-approval")
    starter = _person("person-1", TenantRole.TENANT_ADMIN).model_copy(
        update={"platform_admin": platform_admin}
    )
    with _hosted_run():
        request_id = await _park_and_fail_first_run(client, delegated_operator(starter))
    _AGENT_LOGINS.clear()
    own_login = mint_token(
        client[1],
        sub="person-1",
        tenant_role="tenant_admin",
        tenant_id=str(_TENANT),
        platform_admin=True if platform_admin else None,
    )

    response = await client[0].post(
        f"/api/v1/approvals/{request_id}/rerun",
        json={},
        headers={"Authorization": f"Bearer {own_login}"},
    )

    assert response.status_code == 200, response.text
    assert response.json()["dispatch_status"] == "ok", response.text
    assert _AGENT_LOGINS, "the checks saw the acting agent"
    assert set(_AGENT_LOGINS) == {("agent", False)}
