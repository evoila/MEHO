# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The pages of a target give a Platform Admin the view of an Admin of the tenant.

The target page shows Edit only to an Admin, and the edit window holds the
form "Remove the mark" of a high risk target. Both read the role every role
check reads
(:attr:`~meho_backplane.auth.operator.Operator.effective_tenant_role`): a
Platform Admin counts as an Admin in every tenant, whatever their role
group there is.

Each request goes through the real console route of the app, with a signed
token and a real console session.

* A Platform Admin whose group in the tenant is Operators or Readers opens
  the target page, sees Edit, and reaches the form "Remove the mark".
* The card "Recent operations" of the target shows its rows to such a
  person.
* Controls: a person who is no Platform Admin keeps the view of their
  group. An agent login and a service login keep the view of their own
  role, also with the platform admin claim.
"""

from __future__ import annotations

import asyncio
from typing import Any, Final

import pytest

from tests._console_role_check_logins import (
    MACHINE_LOGINS,
    PLATFORM_ADMINS,
    Console,
    console_env,
)
from tests._hard_to_undo_helpers import TENANT
from tests._targets_helpers import _insert_target

pytestmark = pytest.mark.usefixtures(console_env.__name__)

_NAME: Final = "marked-box"
_PAGE: Final = f"/ui/connectors/{_NAME}"
_EDIT: Final = f"{_PAGE}/edit"
_RECENT: Final = f"{_PAGE}/recent-operations"
_EDIT_BUTTON: Final = f'aria-label="Edit {_NAME}"'
_UNMARK_FORM: Final = f'hx-post="{_PAGE}/high-risk/unmark"'
_NO_EDIT: Final = "re-probe requires tenant_admin"
#: The notice of the card "Recent operations" for a login below the Operator role.
_NO_ROWS: Final = "data-recent-ops-forbidden"


def _marked_target() -> None:
    """A target that an Admin marked as high risk."""
    asyncio.run(
        _insert_target(
            tenant_id=TENANT,
            name=_NAME,
            host=f"{_NAME}.example.test",
            high_risk=True,
            high_risk_source="admin",
        )
    )


def _pages(login: Console) -> tuple[Any, Any]:
    """The target page and the edit window, as *login* gets them."""
    return login.get(_PAGE), login.get(_EDIT)


@pytest.mark.parametrize(
    ("group", "platform_admin"),
    [("Admins", False), *((group, True) for group in PLATFORM_ADMINS)],
)
def test_a_platform_admin_sees_edit_and_reaches_the_form_that_removes_the_mark(
    group: str, platform_admin: bool
) -> None:
    _marked_target()

    page, window = _pages(Console(group, platform_admin=platform_admin))

    assert page.status_code == 200, page.text[:300]
    assert _EDIT_BUTTON in page.text
    assert f'hx-get="{_EDIT}"' in page.text
    assert window.status_code == 200, window.text[:300]
    assert _UNMARK_FORM in window.text
    assert "Remove the mark" in window.text


def test_an_operator_who_is_no_platform_admin_sees_no_edit_and_no_form() -> None:
    _marked_target()

    page, window = _pages(Console("Operators"))

    assert page.status_code == 200, page.text[:300]
    assert _EDIT_BUTTON not in page.text
    assert (window.status_code, window.json()) == (403, {"detail": _NO_EDIT})


def test_a_reader_who_is_no_platform_admin_opens_no_page_of_the_target() -> None:
    _marked_target()

    page, window = _pages(Console("Readers"))

    assert (page.status_code, page.json()) == (403, {"detail": "operator_required"})
    assert (window.status_code, window.json()) == (403, {"detail": _NO_EDIT})


@pytest.mark.parametrize("column", MACHINE_LOGINS)
def test_a_machine_login_with_the_platform_admin_claim_sees_no_edit_and_no_form(
    column: str,
) -> None:
    _marked_target()

    page, window = _pages(Console("Operators", platform_admin=True, column=column))

    assert page.status_code == 200, page.text[:300]
    assert _EDIT_BUTTON not in page.text
    assert (window.status_code, window.json()) == (403, {"detail": _NO_EDIT})


# -- the card "Recent operations" of the target ---------------------------------


@pytest.mark.parametrize(("group", "platform_admin"), [("Operators", False), ("Readers", True)])
def test_a_platform_admin_in_the_readers_group_gets_the_recent_operations(
    group: str, platform_admin: bool
) -> None:
    _marked_target()
    login = Console(group, platform_admin=platform_admin)

    page = login.get(_PAGE)
    card = login.get(_RECENT)

    assert page.status_code == 200, page.text[:300]
    assert f'data-refresh-url="{_RECENT}"' in page.text
    assert _NO_ROWS not in page.text
    assert card.status_code == 200, card.text[:300]
    assert _NO_ROWS not in card.text


@pytest.mark.parametrize("column", ["person", *MACHINE_LOGINS])
def test_a_login_with_only_the_reader_role_gets_no_recent_operations(column: str) -> None:
    _marked_target()
    login = Console("Readers", platform_admin=column != "person", column=column)

    card = login.get(_RECENT)

    assert card.status_code == 403, card.text[:300]
    assert f'data-refresh-url="{_RECENT}"' not in card.text
