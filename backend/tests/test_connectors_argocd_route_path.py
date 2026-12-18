# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""``route_path`` refuses a resource name that can move the request to another path.

A name of ``..`` or ``.``, or one holding a slash, a backslash, ``%``,
``?``, ``#``, a space or a control character, could walk an Argo CD call up
to a different endpoint or add a query to it (a proxy that decodes ``%2F``
or ``%2e`` twice turns them into a slash or a dot). No Kubernetes object can
carry such a name, nor one longer than 253 characters, so ``route_path``
raises before any request is built. Valid names still fill the one
placeholder.
"""

from __future__ import annotations

import pytest

from meho_backplane.connectors.argocd import routes
from meho_backplane.connectors.argocd.routes import (
    APP_GET_ROUTE,
    PROJECT_LIST_ROUTE,
    route_path,
)

#: Every route constant whose path takes a resource name.
_NAMED_ROUTES = tuple(
    sorted(value for key, value in vars(routes).items() if key.endswith("_ROUTE") and "{" in value)
)

_BAD_NAMES = (
    "",
    ".",
    "..",
    "../settings",
    "team/app",
    "/",
    "a\\b",
    "..\\settings",
    "%2F",
    "..%2Fsettings",
    "%2e%2e",
    "%2E%2E",
    "%252F",
    "guestbook%00",
    "guestbook?x=1",
    "guestbook#top",
    "?",
    "#",
    " ",
    "   ",
    "guest book",
    "guestbook\t",
    "guestbook\n",
    "guestbook\r\nX-Injected: 1",
    "guestbook\x00",
    "guestbook\x7f",
    "guestbook\u200b",
    "guestbook\u2028",
    "guestbook\u00a0",
    "a" * 254,
)


@pytest.mark.parametrize("route", _NAMED_ROUTES)
@pytest.mark.parametrize("name", _BAD_NAMES)
def test_a_name_that_can_change_the_path_is_refused(route: str, name: str) -> None:
    with pytest.raises(ValueError, match="not a valid Argo CD resource name"):
        route_path(route, name=name)


@pytest.mark.parametrize(
    ("name", "expected"),
    [
        ("guestbook", "/api/v1/applications/guestbook"),
        ("team.app", "/api/v1/applications/team.app"),
        ("..app", "/api/v1/applications/..app"),
        ("app..v2", "/api/v1/applications/app..v2"),
        ("a-b-1", "/api/v1/applications/a-b-1"),
    ],
)
def test_a_valid_name_fills_the_placeholder(name: str, expected: str) -> None:
    assert route_path(APP_GET_ROUTE, name=name) == expected


def test_every_named_route_is_checked() -> None:
    assert len(_NAMED_ROUTES) == 8


def test_a_name_of_the_longest_length_is_kept() -> None:
    name = "a" * 253
    assert route_path(APP_GET_ROUTE, name=name) == f"/api/v1/applications/{name}"


def test_a_name_that_is_not_text_is_checked_as_text() -> None:
    assert route_path(APP_GET_ROUTE, name=123) == "/api/v1/applications/123"  # type: ignore[arg-type]


def test_a_route_with_no_placeholder_still_needs_no_name() -> None:
    assert route_path(PROJECT_LIST_ROUTE) == "/api/v1/projects"
    with pytest.raises(ValueError, match="placeholder but no name"):
        route_path(APP_GET_ROUTE)
