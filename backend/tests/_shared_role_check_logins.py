# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The logins of the tests of the shared role checks.

:class:`Login` is one login with a signed token: its role group, and for
some the platform admin claim. :func:`rest` sends one request of it to a
REST route of the app; its ``call`` sends ``tools/call`` to ``POST /mcp``.
"""

from __future__ import annotations

from typing import Any, Final

from tests.test_mcp_door_platform_admin import _McpLogin as Login

__all__ = ["MACHINE_LOGINS", "Login", "rest"]

#: The two kinds of machine login. With the platform admin claim each keeps its own role.
MACHINE_LOGINS: Final[tuple[str, ...]] = ("agent_login", "service_login")


def rest(login: Login, method: str, path: str, **request: Any) -> Any:
    """The answer of one REST request of *login*, with its signed token."""
    headers = {"Authorization": f"Bearer {login.token()}"}
    with login.signed_in():
        return login.client.request(method, path, headers=headers, **request)
