# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The console, walked the way a person opens it for the first time.

Sign in, open every surface the side menu offers, open the two panels
the shared top bar has, open a dialog, sign out. It is a breadth test,
not a depth test: what each page *says* is checked by the route tests in
``tests/test_ui_*.py``, which are quicker and more exact. What those
cannot see is a page that fails only in a browser -- a script that
throws, a panel that never opens, a swap that leaves the old markup on
screen -- and that is what this is for.

The surfaces are read from the page rather than listed here. The side
menu is built from ``nav_surfaces`` in ``base.html`` and some of its
entries appear only for some roles, so a list written here would drift
the first time a surface is added. Reading the menu means a new surface
is walked the day it appears.
"""

from __future__ import annotations

from typing import Any

import pytest
from meho_ui.testkit import TopBar, fast_login, settle

pytestmark = pytest.mark.e2e

#: Answers at or above this are a failure. A 404 on a surface the menu
#: itself offers is just as wrong as a 500: the menu promised a page.
_BAD_STATUS = 400


def _surface_links(page: Any) -> list[tuple[str, str]]:
    """Every ``/ui/`` entry of the side menu, as (label, href)."""
    found = page.locator('nav.meho-nav a[href^="/ui/"]')
    pairs = [
        (
            (found.nth(i).inner_text() or "").strip(),
            found.nth(i).get_attribute("href") or "",
        )
        for i in range(found.count())
    ]
    # The menu renders the same surface twice at some widths (the slim
    # core list and the disclosure below it), so keep the first of each.
    seen: dict[str, str] = {}
    for label, href in pairs:
        if href and href not in seen:
            seen[href] = label
    return [(label, href) for href, label in seen.items()]


@pytest.fixture
def signed_in(console: Any, page: Any) -> Any:
    """A page that has been through the console's sign-in shortcut."""
    fast_login(page, console.url("/dev/login"), return_to="/ui/")
    settle(page)
    return page


def test_signing_in_lands_on_the_console(signed_in: Any) -> None:
    """The shortcut has to leave the browser on a console page."""
    assert "/ui/" in signed_in.url
    assert TopBar(signed_in).product_name


def test_every_surface_the_menu_offers_opens(console: Any, signed_in: Any) -> None:
    """Open each entry of the side menu and read what came back.

    The navigation is driven through the browser, not fetched, so a
    surface that renders but throws in a script still counts as broken.
    """
    links = _surface_links(signed_in)
    assert len(links) > 5, f"the side menu offered too few entries to be real: {links}"

    broken: list[str] = []
    for label, href in links:
        response = signed_in.goto(console.url(href))
        settle(signed_in)
        if response is None:
            # No response at all is not a pass. Reading it as status 0
            # would put it below the threshold and hide a dead surface.
            broken.append(f"{label or '(no label)'} ({href}) answered nothing")
        elif response.status >= _BAD_STATUS:
            broken.append(f"{label or '(no label)'} ({href}) answered {response.status}")

    assert not broken, "the side menu offers pages that do not open:\n" + "\n".join(broken)


def test_no_surface_throws_in_the_browser(console: Any, signed_in: Any) -> None:
    """A script that throws is a broken page, even when the HTML is fine."""
    thrown: list[str] = []
    signed_in.on("pageerror", lambda exc: thrown.append(str(exc)))

    for label, href in _surface_links(signed_in):
        signed_in.goto(console.url(href))
        settle(signed_in)
        if thrown:
            pytest.fail(f"{label} ({href}) threw in the browser: {thrown[0]}")


def test_the_user_menu_opens(signed_in: Any) -> None:
    """The bar's one panel is opened by clicking its button.

    The console builds the shared bar without an app switcher -- it
    passes no ``apps`` in ``base.html`` -- so the user menu is the only
    panel there is to open. A test that also reached for the switcher
    would be asserting against a bar this app does not render.
    """
    bar = TopBar(signed_in)

    user = bar.open_user_menu()
    assert user.is_visible()
    assert bar.signed_in_name, "the bar showed nobody as signed in"


def test_a_dialog_opens_and_closes(console: Any, signed_in: Any) -> None:
    """A dialog is the shape most likely to break only in a browser."""
    signed_in.goto(console.url("/ui/"))
    settle(signed_in)

    openers = signed_in.locator("[popovertarget], dialog + button, [data-dialog-open]")
    if openers.count() == 0:
        pytest.skip("the dashboard offers no dialog to open")

    openers.first.click()
    settle(signed_in)
    assert signed_in.locator("dialog[open], [popover]:popover-open").count() > 0


def _session_cookie(page: Any) -> str:
    """The console's session cookie, or an empty string when there is none."""
    for cookie in page.context.cookies():
        if "session" in cookie["name"]:
            return str(cookie["value"])
    return ""


def test_signing_out_ends_the_session(signed_in: Any) -> None:
    """Sign-out has to end the session the browser was holding.

    Being signed out cannot be seen by opening a page: the dev server
    turns the console's sign-in bounce into its own shortcut, so any
    ``/ui/`` request without a session is signed straight back in. What
    the browser keeps is a different session -- so the cookie changing
    is what says the old one really ended.
    """
    before = _session_cookie(signed_in)
    assert before, "the browser held no session to end"

    TopBar(signed_in).sign_out()
    settle(signed_in)

    assert _session_cookie(signed_in) != before
