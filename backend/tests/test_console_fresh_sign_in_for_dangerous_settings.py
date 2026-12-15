# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""A dangerous setting in the web console still needs a fresh sign-in.

An approve needs only a normal session. A dangerous setting in the console
(for example the confirm of the attributes of an imported group) asks
more: the session's own sign-in must be at most
``PER_ACTION_SIGN_IN_MAX_AGE_SECONDS`` old (300 seconds by default).
:func:`~meho_backplane.ui.routes.approvals.sign_in.console_run_auth` gives
the proof of that sign-in, or ``None``.

* A sign-in inside the limit gives the proof: ``channel: web`` and the
  method ``fresh_sign_in``.
* An older sign-in, a sign-in from too far in the future, and a session
  with no sign-in time give no proof.
* A call that did not come from a console session, and a login that is
  not a person, give no proof.
* The limit follows the setting. The removed approval variable changes
  nothing.
"""

from __future__ import annotations

import time
import uuid
from collections.abc import Iterator

import pytest

from meho_backplane.auth.operator import Operator, PrincipalKind, TenantRole
from meho_backplane.settings import get_settings
from meho_backplane.ui.routes.approvals.sign_in import console_run_auth, fresh_sign_in_url

_TENANT = uuid.UUID("aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa")


@pytest.fixture(autouse=True)
def _settings_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", "https://keycloak.test/realms/meho")
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", "meho-backplane")
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    for name in ("PER_ACTION_SIGN_IN_MAX_AGE_SECONDS", "YOLO_MODE", "YOLO_MODE_ROBOT_SUB"):
        monkeypatch.delenv(name, raising=False)
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


def _admin(
    age: int | None,
    *,
    web_session: bool = True,
    kind: PrincipalKind = PrincipalKind.USER,
) -> Operator:
    """An Admin whose sign-in is *age* seconds old; ``None``: no sign-in time."""
    return Operator(
        sub="admin-1",
        raw_jwt="header.payload.signature",
        tenant_id=_TENANT,
        tenant_role=TenantRole.TENANT_ADMIN,
        principal_kind=kind,
        acr="1",
        auth_time=None if age is None else int(time.time()) - age,
        sid="kc-sid-1",
        web_session=web_session,
    )


@pytest.mark.asyncio
async def test_a_sign_in_inside_the_limit_gives_the_proof() -> None:
    admin = _admin(200)

    proof = await console_run_auth(admin)

    assert proof is not None
    assert proof.audit_payload(admin.sub) == {
        "channel": "web",
        "method": "fresh_sign_in",
        "auth_time": admin.auth_time,
        "acr": "1",
        "sign_in_key": proof.sign_in_key(admin.sub),
    }


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "age", [400, 2 * 3600, -120, None], ids=["400s", "2h", "from-the-future", "no-time"]
)
async def test_a_sign_in_outside_the_limit_gives_no_proof(age: int | None) -> None:
    assert await console_run_auth(_admin(age)) is None


@pytest.mark.asyncio
async def test_a_small_clock_drift_still_gives_the_proof() -> None:
    assert await console_run_auth(_admin(-30)) is not None


@pytest.mark.asyncio
async def test_a_call_outside_a_console_session_gives_no_proof() -> None:
    assert await console_run_auth(_admin(10, web_session=False)) is None


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", [PrincipalKind.AGENT, PrincipalKind.SERVICE])
async def test_a_login_that_is_not_a_person_gives_no_proof(kind: PrincipalKind) -> None:
    assert await console_run_auth(_admin(10, kind=kind)) is None


@pytest.mark.asyncio
async def test_the_limit_follows_the_per_action_setting(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PER_ACTION_SIGN_IN_MAX_AGE_SECONDS", "60")
    get_settings.cache_clear()

    assert await console_run_auth(_admin(120)) is None
    assert await console_run_auth(_admin(30)) is not None


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("variable", "value"),
    [("FRESH_SIGN_IN_MAX_AGE_SECONDS", "3600"), ("APPROVAL_SIGN_IN_LEVEL", "off")],
)
async def test_a_removed_sign_in_variable_does_not_lift_the_limit(
    variable: str, value: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(variable, value)
    get_settings.cache_clear()

    assert await console_run_auth(_admin(400)) is None


def test_the_sign_in_link_asks_for_the_credentials_again() -> None:
    assert fresh_sign_in_url("/ui/connectors/registry") == (
        "/ui/auth/login?return_to=%2Fui%2Fconnectors%2Fregistry&fresh_sign_in=1"
    )
