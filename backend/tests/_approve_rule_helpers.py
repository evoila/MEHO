# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Requests, logins and doors for the tests of the one approve rule.

A waiting request is stored as the park stores it: the level in force in
``safety_level`` and the row's own level in ``registered_level``. The
relation of the person who approves comes from the stored fields the park
fills: who asked (``principal_sub``, ``principal_kind``) and the people
behind a machine login (``people_behind``).

The doors are the real routes: the web console's
``POST /ui/approvals/{id}/approve`` with a console session and its CSRF
token, and ``POST /api/v1/approvals/{id}/approve`` with a person's token
from the approval sign-in, as the command line sends it. The run after the
approval is not part of these tests: the REST route's re-dispatch and the
console's background run are replaced, so only the decision is checked.
"""

from __future__ import annotations

import asyncio
import re
import time
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import timedelta
from html import unescape
from types import SimpleNamespace
from typing import Any, Final

import pytest
import respx
from cryptography.fernet import Fernet
from fastapi.testclient import TestClient
from sqlalchemy import select

from meho_backplane.auth.jwt import clear_jwks_cache
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import ApprovalRequest, AuditLog, TenantPolicy
from meho_backplane.main import app
from meho_backplane.operations._validate import compute_params_hash
from meho_backplane.policy.document import document_of, parse_policy_file
from meho_backplane.settings import get_settings
from meho_backplane.ui.auth import SESSION_COOKIE_NAME
from meho_backplane.ui.auth.session_store import create_session
from meho_backplane.ui.csrf import CSRF_COOKIE_NAME, CSRF_HEADER_NAME, mint_csrf_token
from tests._oidc_jwt_helpers import (
    AUDIENCE,
    DEFAULT_TENANT_ID,
    ISSUER,
    make_rsa_keypair,
    mint_token,
    mock_discovery_and_jwks,
    public_jwks,
)

TENANT: Final = uuid.UUID(DEFAULT_TENANT_ID)
OP_ID: Final = "approvebox.change"
CONNECTOR: Final = "approvebox-1.x"
PARAMS: Final[dict[str, Any]] = {"name": "approve-rule-cell"}

#: The token claims of each role of the plan: (tenant role, platform admin).
ROLE_CLAIMS: Final[dict[str, tuple[str, bool]]] = {
    "Reader": ("read_only", False),
    "Operator": ("operator", False),
    "Admin": ("tenant_admin", False),
    "Platform Admin": ("tenant_admin", True),
}

#: The person who approves in every cell.
APPROVER: Final = "approver-person"


@contextmanager
def approve_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """The sign-in, console and approval settings; the run after approval replaced."""
    from meho_backplane.api.v1 import approvals as approvals_module
    from meho_backplane.ui.routes.approvals import routes as console_routes

    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", ISSUER)
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", AUDIENCE)
    monkeypatch.setenv("KEYCLOAK_JWT_LEEWAY_SECONDS", "30")
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    monkeypatch.setenv("UI_SESSION_ENCRYPTION_KEY", Fernet.generate_key().decode())
    monkeypatch.setenv("UI_KEYCLOAK_CLIENT_ID", "meho-web")
    monkeypatch.setenv("APPROVAL_SIGN_IN_LEVEL", "observe")

    async def _resume(**_kwargs: Any) -> Any:
        return SimpleNamespace(status="ok", op_id=OP_ID, result=None, error=None)

    async def _no_run(*_args: Any) -> None:
        return None

    monkeypatch.setattr(approvals_module, "_resume_dispatch_after_approval", _resume)
    monkeypatch.setattr(console_routes, "start_approved_run", _no_run)
    get_settings.cache_clear()
    clear_jwks_cache()
    yield
    get_settings.cache_clear()
    clear_jwks_cache()


def park(
    level: str,
    *,
    principal_sub: str,
    principal_kind: str = "user",
    people_behind: list[dict[str, str]] | None = None,
    registered: str | None = None,
    no_registered_level: bool = False,
    op_id: str = OP_ID,
) -> uuid.UUID:
    """Store one waiting request at the level in force *level*; return its id.

    *registered* is the row's own level (default: *level*). With
    *no_registered_level* the card has no ``registered_level`` key, as a
    card made before release 0.50. *op_id* is the operation the request
    asks for.
    """
    effect: dict[str, Any] = {"op_id": op_id, "safety_level": level}
    if not no_registered_level:
        effect["registered_level"] = registered or level

    async def _do() -> uuid.UUID:
        async with get_sessionmaker()() as session, session.begin():
            row = ApprovalRequest(
                tenant_id=TENANT,
                principal_sub=principal_sub,
                principal_kind=principal_kind,
                op_id=op_id,
                connector_id=CONNECTOR,
                params=PARAMS,
                params_hash=compute_params_hash(PARAMS),
                proposed_effect=effect,
                preview_hash="preview-hash" if (registered or level) == "destructive" else None,
                people_behind=people_behind,
                status="pending",
            )
            session.add(row)
            await session.flush()
            return row.id

    return asyncio.run(_do())


def store_tenant_policy(text: str) -> None:
    """Store *text* as the tenant's policy file."""
    parsed = parse_policy_file(text.encode())
    model = parsed.model
    assert model is not None, parsed.mistakes

    async def _do() -> None:
        async with get_sessionmaker()() as session, session.begin():
            session.add(TenantPolicy(tenant_id=TENANT, document=document_of(model), set_by_sub="a"))

    asyncio.run(_do())


def window_row(page: str, mark: str) -> str | None:
    """The text of the row of the request window that carries the attribute *mark*, or ``None``."""
    found = re.search(rf"<div[^>]*{mark}[^>]*>.*?<dd[^>]*>(.*?)</dd>", page, re.DOTALL)
    return " ".join(unescape(found.group(1)).split()) if found else None


def window_sign(page: str) -> str:
    """The text of the note of the request window that says whether the person may approve."""
    found = re.search(r"<div[^>]*data-approve-right=[^>]*>(.*?)</div>", page, re.DOTALL)
    assert found is not None, "the window has no approve sign"
    return " ".join(unescape(re.sub(r"<[^>]+>", " ", found.group(1))).split())


def status_of(request_id: uuid.UUID) -> str:
    async def _do() -> str:
        async with get_sessionmaker()() as session:
            row = await session.get(ApprovalRequest, request_id)
            assert row is not None
            return row.status

    return asyncio.run(_do())


def decision_row(request_id: uuid.UUID) -> AuditLog | None:
    """The ``approval.decision`` audit row of *request_id*, or ``None``."""

    async def _do() -> AuditLog | None:
        async with get_sessionmaker()() as session:
            rows = (
                await session.scalars(select(AuditLog).where(AuditLog.path == "approval.decision"))
            ).all()
        for row in rows:
            if (row.payload or {}).get("approval_request_id") == str(request_id):
                return row
        return None

    return asyncio.run(_do())


#: The path prefix of each door's decision routes.
_DOOR_PREFIX: Final[dict[str, str]] = {"rest": "/api/v1/approvals", "console": "/ui/approvals"}


def attempt_row(request_id: uuid.UUID, door: str, decision: str = "approve") -> AuditLog | None:
    """The audit row of the *decision* request sent for *request_id* through *door*, or ``None``.

    It is the row MEHO writes for the HTTP request itself. A refused
    attempt has only this row: no ``approval.decision`` row exists.
    """
    path = f"{_DOOR_PREFIX[door]}/{request_id}/{decision}"

    async def _do() -> AuditLog | None:
        async with get_sessionmaker()() as session:
            return (await session.scalars(select(AuditLog).where(AuditLog.path == path))).first()

    return asyncio.run(_do())


class Approver:
    """One person with one role, and the two doors they approve through."""

    def __init__(self, role: str, *, sub: str = APPROVER) -> None:
        self.role = role
        self.sub = sub
        self.key = make_rsa_keypair(f"kid-approve-{uuid.uuid4().hex[:8]}")
        self.client = TestClient(app, follow_redirects=False)

    def _claims(self) -> dict[str, Any]:
        tenant_role, platform_admin = ROLE_CLAIMS[self.role]
        return {
            "sub": self.sub,
            "tenant_id": str(TENANT),
            "tenant_role": tenant_role,
            "platform_admin": platform_admin or None,
        }

    @contextmanager
    def signed_in(self) -> Iterator[None]:
        clear_jwks_cache()
        with respx.mock(assert_all_called=False) as mock:
            mock_discovery_and_jwks(mock, public_jwks(self.key))
            yield

    def rest_token(self) -> str:
        """A token from the approval sign-in, as the command line sends it."""
        return mint_token(self.key, fresh_sign_in=True, **self._claims())

    def rest(self, path: str, *, method: str = "post", body: Any = None) -> Any:
        headers = {"Authorization": f"Bearer {self.rest_token()}"}
        with self.signed_in():
            return self.client.request(method.upper(), path, json=body, headers=headers)

    def approve(self, door: str, request_id: uuid.UUID) -> Any:
        """Approve *request_id* through *door* (``rest`` or ``console``)."""
        if door == "rest":
            return self.rest(f"/api/v1/approvals/{request_id}/approve", body={"params": PARAMS})
        return self._console(f"/ui/approvals/{request_id}/approve")

    def reject(self, door: str, request_id: uuid.UUID) -> Any:
        """Reject *request_id* through *door* (``rest`` or ``console``)."""
        if door == "rest":
            return self.rest(f"/api/v1/approvals/{request_id}/reject", body={"reason": "no"})
        return self._console(f"/ui/approvals/{request_id}/reject")

    def open(self, request_id: uuid.UUID) -> Any:
        """Open the request window of *request_id* in the web console, with no click."""
        return self._console(f"/ui/approvals/{request_id}", method="get")

    def _console(self, path: str, *, method: str = "post") -> Any:
        access = mint_token(
            self.key,
            extra_claims={
                "auth_time": int(time.time()),
                "acr": "1",
                "sid": str(uuid.uuid4()),
                "azp": "meho-web",
            },
            **self._claims(),
        )

        async def _session() -> uuid.UUID:
            async with get_sessionmaker()() as session, session.begin():
                made = await create_session(
                    session,
                    operator_sub=self.sub,
                    tenant_id=TENANT,
                    access_token=access,
                    refresh_token="-".join(("refresh", "value")),
                    lifetime=timedelta(hours=1),
                )
                return made.id

        session_id = str(asyncio.run(_session()))
        csrf = mint_csrf_token(session_id)
        self.client.cookies.set(SESSION_COOKIE_NAME, session_id)
        self.client.cookies.set(CSRF_COOKIE_NAME, csrf)
        try:
            with self.signed_in():
                if method == "get":
                    return self.client.get(path)
                return self.client.post(
                    path, data={"reason": "checked"}, headers={CSRF_HEADER_NAME: csrf}
                )
        finally:
            self.client.cookies.clear()

    def listed_may_approve(self, request_id: uuid.UUID) -> bool | None:
        """The ``may_approve`` field of the approvals list for *request_id*."""
        response = self.rest("/api/v1/approvals?status=pending", method="get")
        if response.status_code == 403:
            return None
        assert response.status_code == 200, response.text
        for row in response.json():
            if row["id"] == str(request_id):
                return bool(row["may_approve"])
        raise AssertionError(f"request {request_id} is not in the list")
