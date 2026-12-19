# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The shared ``/ui/*`` operator lift and CSRF cookie helper.

Every console route lifts the operator from the BFF session through
:func:`meho_backplane.ui.roles.lift_ui_operator` (strict) or
:func:`meho_backplane.ui.roles.resolve_ui_operator` (soft), and sets the
CSRF cookie through :func:`meho_backplane.ui.csrf.set_csrf_cookie`. These
tests pin the failing paths (session gone, swapped token, a token of a
second tenant, a dead session), the role flags for every role, the cookie
attributes, and a guard that no route grows its own copy again.
"""

from __future__ import annotations

import re
import uuid
from collections.abc import Iterator
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, patch

import pytest
from fastapi import HTTPException, status
from starlette.responses import Response
from structlog.testing import capture_logs

from meho_backplane.auth.operator import Operator, TenantRole
from meho_backplane.ui import roles
from meho_backplane.ui.auth.middleware import UISessionContext
from meho_backplane.ui.auth.refresh import SESSION_EXPIRED_DETAIL
from meho_backplane.ui.auth.tenant import TenantChangedError, TenantRemovedError
from meho_backplane.ui.csrf import CSRF_COOKIE_NAME, set_csrf_cookie

_SUB = "person-a"
_TENANT_A = uuid.UUID("00000000-0000-0000-0000-0000000000a1")
_TENANT_B = uuid.UUID("00000000-0000-0000-0000-0000000000b2")
#: Made-up secret: it must never show in an error or a log line.
_FAKE_TOKEN = "fake-access-token-7f3c9e"

_UI_ROOT = Path(roles.__file__).parent
#: Stand-in for a loaded session row.
_ROW = object()


@pytest.fixture(autouse=True)
def _audience() -> Iterator[None]:
    """The lift reads only the audience from settings; the log ref needs no key here."""
    with (
        patch.object(roles, "session_ref", return_value="ref"),
        patch.object(roles, "get_settings", return_value=SimpleNamespace(keycloak_audience="meho")),
    ):
        yield


def _ctx(*, sub: str = _SUB, tenant_id: uuid.UUID = _TENANT_A) -> UISessionContext:
    return UISessionContext(session_id=uuid.uuid4(), operator_sub=sub, tenant_id=tenant_id)


def _operator(
    *,
    sub: str = _SUB,
    tenant_id: uuid.UUID = _TENANT_A,
    role: TenantRole = TenantRole.OPERATOR,
) -> Operator:
    return Operator(
        sub=sub,
        name=sub,
        email=None,
        raw_jwt=_FAKE_TOKEN,
        tenant_id=tenant_id,
        tenant_role=role,
    )


def _lift_with(*, session: Any = _ROW, verify: Any) -> Any:
    """Patch the two calls the shared lift makes."""
    load = patch.object(roles, "load_fresh_session", AsyncMock(return_value=session))
    if isinstance(verify, BaseException):
        check = patch.object(
            roles, "verify_access_token_with_refresh", AsyncMock(side_effect=verify)
        )
    else:
        check = patch.object(
            roles, "verify_access_token_with_refresh", AsyncMock(return_value=(session, verify))
        )
    return load, check


# ---------------------------------------------------------------------------
# lift_ui_operator (strict)
# ---------------------------------------------------------------------------


async def test_lift_returns_the_operator_when_the_token_matches_the_session() -> None:
    operator = _operator()
    load, check = _lift_with(verify=operator)
    with load, check as verify:
        assert await roles.lift_ui_operator(_ctx()) is operator
    # The check runs in the session's tenant, never a tenant from the request.
    assert verify.await_args.kwargs["request_tenant"] == _TENANT_A


async def test_lift_raises_401_when_the_session_row_is_gone() -> None:
    load, check = _lift_with(session=None, verify=_operator())
    with load, check as verify, pytest.raises(HTTPException) as caught:
        await roles.lift_ui_operator(_ctx())
    assert caught.value.status_code == status.HTTP_401_UNAUTHORIZED
    assert caught.value.detail == "ui_session_required"
    verify.assert_not_awaited()


async def test_lift_raises_401_when_the_token_belongs_to_another_person() -> None:
    load, check = _lift_with(verify=_operator(sub="person-b"))
    with load, check, pytest.raises(HTTPException) as caught:
        await roles.lift_ui_operator(_ctx())
    assert caught.value.status_code == status.HTTP_401_UNAUTHORIZED
    assert caught.value.detail == "ui_session_identity_mismatch"


async def test_lift_raises_401_when_the_token_is_for_a_second_tenant() -> None:
    """Same person, token of tenant B on a session of tenant A: no cross-tenant read."""
    load, check = _lift_with(verify=_operator(tenant_id=_TENANT_B, role=TenantRole.TENANT_ADMIN))
    with load, check, pytest.raises(HTTPException) as caught:
        await roles.lift_ui_operator(_ctx(tenant_id=_TENANT_A))
    assert caught.value.status_code == status.HTTP_401_UNAUTHORIZED
    assert caught.value.detail == "ui_session_identity_mismatch"


async def test_lift_passes_a_token_check_error_on_unchanged() -> None:
    bad = HTTPException(status_code=401, detail="signature_verification_failed")
    load, check = _lift_with(verify=bad)
    with load, check, pytest.raises(HTTPException) as caught:
        await roles.lift_ui_operator(_ctx())
    assert caught.value is bad


async def test_lift_mismatch_keeps_the_token_out_of_the_error_and_the_log() -> None:
    load, check = _lift_with(verify=_operator(sub="person-b"))
    with capture_logs() as logs, load, check, pytest.raises(HTTPException) as caught:
        await roles.lift_ui_operator(_ctx())
    assert _FAKE_TOKEN not in str(caught.value.detail)
    assert _FAKE_TOKEN not in repr(logs)
    assert any(entry["event"] == "ui_session_identity_mismatch" for entry in logs)


# ---------------------------------------------------------------------------
# resolve_ui_operator (soft)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "verify",
    [
        pytest.param(RuntimeError("jwks unreachable"), id="jwks-down"),
        pytest.param(HTTPException(status_code=503, detail="jwks_unavailable"), id="check-503"),
        pytest.param(HTTPException(status_code=401, detail="bad_signature"), id="bad-token"),
    ],
)
async def test_soft_lift_returns_none_when_the_check_fails(verify: Any) -> None:
    load, check = _lift_with(verify=verify)
    with load, check:
        assert await roles.resolve_ui_operator(_ctx()) is None


@pytest.mark.parametrize(
    ("session", "verify", "detail"),
    [
        pytest.param(None, _operator(), "ui_session_required", id="session-gone"),
        pytest.param(
            _ROW, _operator(sub="person-b"), "ui_session_identity_mismatch", id="other-person"
        ),
        pytest.param(
            _ROW,
            _operator(tenant_id=_TENANT_B, role=TenantRole.TENANT_ADMIN),
            "ui_session_identity_mismatch",
            id="second-tenant",
        ),
        pytest.param(
            _ROW,
            HTTPException(status_code=401, detail=SESSION_EXPIRED_DETAIL),
            SESSION_EXPIRED_DETAIL,
            id="dead-session",
        ),
    ],
)
async def test_soft_lift_passes_a_dead_gone_or_swapped_session_on(
    session: Any, verify: Any, detail: str
) -> None:
    """These fail closed; they never look like a viewer with no rights."""
    load, check = _lift_with(session=session, verify=verify)
    with load, check, pytest.raises(HTTPException) as caught:
        await roles.resolve_ui_operator(_ctx())
    assert caught.value.status_code == status.HTTP_401_UNAUTHORIZED
    assert caught.value.detail == detail


async def test_soft_lift_401_keeps_the_token_out_of_the_error_and_the_log() -> None:
    load, check = _lift_with(verify=_operator(sub="person-b"))
    with capture_logs() as logs, load, check, pytest.raises(HTTPException) as caught:
        await roles.resolve_ui_operator(_ctx())
    assert _FAKE_TOKEN not in str(caught.value.detail)
    assert _FAKE_TOKEN not in repr(logs)


@pytest.mark.parametrize("error", [TenantChangedError, TenantRemovedError])
async def test_soft_lift_reraises_a_tenant_change(error: type[Exception]) -> None:
    load, check = _lift_with(verify=error())
    with load, check, pytest.raises(error):
        await roles.resolve_ui_operator(_ctx())


# ---------------------------------------------------------------------------
# role_probe
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("operator", "is_admin", "is_operator"),
    [
        pytest.param(None, False, False, id="no-lift"),
        pytest.param(_operator(role=TenantRole.READ_ONLY), False, False, id="reader"),
        pytest.param(_operator(role=TenantRole.OPERATOR), False, True, id="operator"),
        pytest.param(_operator(role=TenantRole.TENANT_ADMIN), True, True, id="tenant-admin"),
    ],
)
def test_role_probe_flags(operator: Operator | None, is_admin: bool, is_operator: bool) -> None:
    probe = roles.role_probe(operator)
    assert (probe.is_tenant_admin, probe.is_operator) == (is_admin, is_operator)


# ---------------------------------------------------------------------------
# set_csrf_cookie
# ---------------------------------------------------------------------------


def test_set_csrf_cookie_sets_the_shared_attributes() -> None:
    response = Response()
    set_csrf_cookie(response, "tok.123")
    header = response.headers["set-cookie"]
    assert header.startswith(f"{CSRF_COOKIE_NAME}=tok.123;")
    lowered = header.lower()
    assert "secure" in lowered
    assert "samesite=strict" in lowered
    assert "path=/ui" in lowered
    # HTMX must read it to send X-CSRF-Token.
    assert "httponly" not in lowered


def test_set_csrf_cookie_with_an_empty_token_still_sets_the_attributes() -> None:
    response = Response()
    set_csrf_cookie(response, "")
    lowered = response.headers["set-cookie"].lower()
    assert lowered.startswith(f"{CSRF_COOKIE_NAME}=;") or lowered.startswith(
        f'{CSRF_COOKIE_NAME}="";'
    )
    assert "samesite=strict" in lowered


# ---------------------------------------------------------------------------
# No route grows its own copy again
# ---------------------------------------------------------------------------


def _ui_sources() -> list[tuple[Path, str]]:
    return [(path, path.read_text()) for path in _UI_ROOT.rglob("*.py")]


def test_only_csrf_module_sets_the_csrf_cookie() -> None:
    hand_rolled = re.compile(r"set_cookie\(\s*(?:key=)?(?:CSRF_COOKIE_NAME|[\"']meho_csrf[\"'])")
    offenders = [
        str(path.relative_to(_UI_ROOT))
        for path, text in _ui_sources()
        if hand_rolled.search(text) and path.name != "csrf.py"
    ]
    assert offenders == []
    copies = [
        str(path.relative_to(_UI_ROOT))
        for path, text in _ui_sources()
        if re.search(r"^def _?set_csrf_cookie\(", text, re.M) and path.name != "csrf.py"
    ]
    assert copies == []


def test_route_modules_do_not_check_the_session_token_themselves() -> None:
    """Routes lift through ``ui/roles.py``; only the auth chassis calls the token check."""
    offenders = [
        str(path.relative_to(_UI_ROOT))
        for path, text in _ui_sources()
        if path.is_relative_to(_UI_ROOT / "routes")
        and "verify_access_token_with_refresh(" in text
        # The tenant picker checks the token before a tenant is chosen.
        and path.name != "tenant.py"
    ]
    assert offenders == []
