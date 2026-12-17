# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Made-up operations and addresses for ``test_approval_address_secret_hidden.py``.

The dispatcher imports a multi-step handler by its module path, so the
handlers live at module level here. Each one records what it got, so a
test can check what the approved run sent.

Every address is built from parts when the test runs. No line of this
file holds a complete address with a secret part.
"""

from __future__ import annotations

from typing import Any

from meho_backplane.auth.operator import Operator
from meho_backplane.operations import register_typed_operation
from meho_backplane.operations._preview import approved_preview
from meho_backplane.operations.composite import composite_resume_state

from . import _composite_wait_audit_helpers as h

DOWNLOAD_OP_ID = "example.download"
PARENT_OP_ID = "vault.composite.example_download_parent"
STATE_OP_ID = "vault.composite.example_download_saved_link"

HOST = "files.example.test"

#: The made-up secret value of every test.
VALUE = "-".join(["made", "up", "value", "4711"])
#: A second made-up secret value, for a text with two addresses.
OTHER_VALUE = "-".join(["other", "made", "up", "value", "4712"])

#: The params each handler got, in order.
received: list[tuple[str, dict[str, Any]]] = []
#: The link the saved-link operation saves for its second part.
link_to_save: list[str] = [""]
#: The saved state the saved-link operation got back after the approval.
states_seen: list[Any] = []
#: The preview of the approval card that each run of the download read.
previews_seen: list[Any] = []


def with_login(
    *,
    scheme: str | None = "https",
    slashes: bool = True,
    path: str = "/a/index",
    user: str = "reader",
    login_value: str = VALUE,
) -> str:
    """An address with the user name *user* and the password *login_value* (:data:`VALUE`)."""
    start = "" if scheme is None else scheme + ":"
    lead = "//" if slashes else ""
    return "".join([start, lead, user, ":", login_value, "@", HOST, path])


def two_logins(separator: str) -> str:
    """Two addresses with no scheme in one text, each with its own password."""
    first = with_login(scheme=None, slashes=False)
    second = with_login(scheme=None, slashes=False, user="writer", login_value=OTHER_VALUE)
    return first + separator + second


def with_query(
    name: str,
    *,
    separator: str = "&",
    host: str = HOST,
    value: str = VALUE,
    scheme: str | None = "https",
) -> str:
    """An address whose query parameter *name* holds *value* (:data:`VALUE`), between two others."""
    pairs = ["page=1", name + "=" + value, "size=10"]
    start = "" if scheme is None else scheme + "://"
    return "".join([start, host, "/a/index", "?", separator.join(pairs)])


def with_path_part() -> str:
    """An address with :data:`VALUE` as one part of its path."""
    return "/".join(["https:", "", HOST, "store", VALUE, "index"])


async def download_handler(target: Any, params: dict[str, Any]) -> dict[str, Any]:
    received.append((DOWNLOAD_OP_ID, dict(params)))
    previews_seen.append(approved_preview(DOWNLOAD_OP_ID))
    return {"saved": True}


async def register_download_op(embedding: Any) -> None:
    """Register the typed download: every call waits for a person."""
    await register_typed_operation(
        product="vault",
        version="1.x",
        impl_id="vault",
        op_id=DOWNLOAD_OP_ID,
        handler=download_handler,
        summary="Download a file.",
        description="Download a file.",
        parameter_schema={"type": "object"},
        when_to_use=None,
        safety_level="caution",
        requires_approval=True,
        embedding_service=embedding,
    )


async def download_parent_composite(operator: Operator, target: Any, params: dict[str, Any]) -> Any:
    """A multi-step operation that takes an address; its one step takes only a name."""
    received.append((PARENT_OP_ID, dict(params)))
    gated = await h.gate(operator, target, h.STEP_A)
    if gated is not None:
        return gated
    return {"done": True}


async def saved_link_composite(operator: Operator, target: Any, params: dict[str, Any]) -> Any:
    """A multi-step operation that saves a link for the part after its waiting step."""
    state = composite_resume_state(STATE_OP_ID)
    gated = await h.gate(
        operator,
        target,
        h.STEP_A,
        resume_state={"link": link_to_save[0]},
        after_main_effect=True,
    )
    if gated is not None:
        return gated
    states_seen.append(state)
    return {"done": True}
