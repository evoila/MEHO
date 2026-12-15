# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The facts a person confirms for a plain imported operation.

An imported operation whose facts nobody confirmed waits for a person on
every call. A test that needs such an operation to run stores these seven
facts on its row first, as the confirm step of the review drawer does: a
read for ``GET`` and ``HEAD``, a change for every other method, and
nothing else. The wait itself is pinned in ``test_policy_switch_cells.py``.
"""

from __future__ import annotations

from typing import Any

__all__ = ["confirm_imported_rows", "confirmed_facts"]


def confirmed_facts(method: str | None) -> dict[str, Any]:
    """The seven confirmed facts of a plain imported read (``GET``, ``HEAD``) or change."""
    facts: dict[str, Any] = dict.fromkeys(
        (
            "changes_rights",
            "deletes",
            "cannot_be_undone",
            "runs_caller_code",
            "turns_off_safeguard",
            "interrupts_service",
        ),
        False,
    )
    facts["effect"] = "read" if (method or "GET").upper() in ("GET", "HEAD") else "change"
    return facts


async def confirm_imported_rows() -> int:
    """Store the confirmed facts on every imported row that has none; return how many.

    For a test that imports its operations through the real import code,
    which stores no facts: this is what the confirm step does afterwards.
    """
    from sqlalchemy import select

    from meho_backplane.db.engine import get_sessionmaker
    from meho_backplane.db.models import EndpointDescriptor

    async with get_sessionmaker()() as session, session.begin():
        rows = (
            await session.scalars(
                select(EndpointDescriptor).where(
                    EndpointDescriptor.source_kind == "ingested",
                    EndpointDescriptor.effect.is_(None),
                )
            )
        ).all()
        for row in rows:
            for name, value in confirmed_facts(row.method).items():
                setattr(row, name, value)
    return len(rows)
