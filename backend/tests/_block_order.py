# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""A block as the block route writes it, without the step that ends approved requests.

The tests of the checks at run time use it. The block route itself ends
every approved request of the login that has not run
(``tests/test_principal_block_ends_approved_requests.py``). An approve that
read the block list just before the block was written can commit after that
step; its request is approved and only the checks at run time stop it.
"""

from __future__ import annotations

from datetime import UTC, datetime

from meho_backplane.auth import principal_block
from meho_backplane.auth.operator import Operator


async def _block_written_after_the_end_step(
    admin: Operator, sub: str, reason: str = "left the team"
) -> None:
    """The order where an approve commits after the block's end step."""
    scope = principal_block._scope_of(admin)
    values = {
        "sub": sub,
        "scope": scope,
        "tenant_id": None if scope == principal_block.BLOCK_SCOPE_ALL else admin.tenant_id,
        "reason": reason,
        "blocked_by_sub": admin.sub,
        "blocked_at": datetime.now(UTC),
    }
    await principal_block._write_block(admin, values, ("POST", principal_block._REST_ROUTE))
    principal_block.reset_block_cache()
