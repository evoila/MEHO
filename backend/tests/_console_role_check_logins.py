# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The logins of the tests of the role checks of the web console pages.

:class:`Console` is one login with a signed token and a real console
session: its role group, and for some the platform admin claim. It sends
requests to the console routes of the app, as a browser does: the session
cookie, and for a form the CSRF token.

:data:`AS_AN_ADMIN` are the logins that get the answer of an Admin of the
tenant, and :data:`PLATFORM_ADMINS` the role groups of a platform admin who
is below Admin in the tenant.
"""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any, Final
from unittest.mock import patch

import pytest

from tests._kb_embedding_stub import fake_embedding_service
from tests._policy_doors_helpers import doors_env, seed_tenant
from tests.test_platform_admin_asks_role_floor import _Login

__all__ = [
    "AS_AN_ADMIN",
    "MACHINE_LOGINS",
    "PLATFORM_ADMINS",
    "Console",
    "console_env",
]

#: ``(role group, platform admin)``: an Admin of the tenant, and the two
#: platform admins who get the Admin's answer.
AS_AN_ADMIN: Final = [("Admins", False), ("Readers", True), ("Operators", True)]
#: The role groups of a platform admin who is below Admin in the tenant.
PLATFORM_ADMINS: Final = ("Readers", "Operators")
#: The two kinds of machine login. With the platform admin claim each keeps its own role.
MACHINE_LOGINS: Final = ("agent_login", "service_login")


class Console(_Login):
    """One login in the web console: a signed token and a console session."""

    def __init__(self, group: str, *, platform_admin: bool = False, column: str = "person") -> None:
        super().__init__(column, group, platform_admin=platform_admin)
        if column == "person":
            self.sub = f"person-{group.lower()}{'-platform-admin' if platform_admin else ''}"

    def get(self, path: str, **request: Any) -> Any:
        """The answer of one console page."""
        self._console()
        with self.signed_in():
            return self.client.get(path, **request)

    def send(self, method: str, path: str, form: dict[str, Any] | None = None) -> Any:
        """The answer of one console form, sent as htmx sends it."""
        csrf = self._console()
        headers = {"X-CSRF-Token": csrf, "HX-Request": "true"}
        with self.signed_in():
            return self.client.request(method, path, data=form or {}, headers=headers)

    def post(self, path: str, form: dict[str, Any] | None = None) -> Any:
        return self.send("POST", path, form)


@pytest.fixture
def console_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """The sign-in and console settings, the tenant, and a stand-in for the embedding model."""
    with (
        doors_env(monkeypatch),
        patch(
            "meho_backplane.retrieval.indexer.get_embedding_service",
            return_value=fake_embedding_service(),
        ),
    ):
        seed_tenant()
        yield
