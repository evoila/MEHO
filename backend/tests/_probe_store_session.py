# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""A probe run as MEHO runs it: a stored target, a real session and the caller's view.

The probe stores its result only after it reads the target a second time
under a row lock and checks the caller's view on the locked values. So a
test that calls the probe directly stores its target first, gives the probe
a session that can read it, and binds the view of its operator.
"""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

from sqlalchemy.ext.asyncio import AsyncSession

from meho_backplane.auth.operator import Operator
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.targets.caller_view import caller_view


@asynccontextmanager
async def stored_probe_session(target: Any, operator: Operator) -> AsyncIterator[AsyncSession]:
    """A session in which *target* is stored, with the view of *operator* bound."""
    async with get_sessionmaker()() as session, session.begin():
        session.add(target)
        await session.flush()
        with caller_view(operator):
            yield session
