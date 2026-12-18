# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The approval card of ``proxmox.api.get_secret``: what MEHO will read.

The operation declares a credential read, so the card gets no generic
params echo. Without this builder the approver would not see which path
the call reads. The card shows the ``path`` and the ``query`` with every
secret-named value hidden; MEHO hides a secret-named field inside a text
value on every card after this
(:func:`~meho_backplane.operations._preview.build_proposed_effect`).
No request is sent to Proxmox.
"""

from __future__ import annotations

from typing import Any

from meho_backplane.operations._preview import (
    PreviewContext,
    _scrub_secret_param_keys,
    register_preview_builder,
)

__all__ = ["build_get_secret_preview"]


async def build_get_secret_preview(ctx: PreviewContext) -> dict[str, Any] | None:
    """Card of ``proxmox.api.get_secret``: the method, the path and the hidden-secret query."""
    path = ctx.params.get("path")
    if not isinstance(path, str):
        return None
    query = ctx.params.get("query")
    return {
        "method": "GET",
        "path": path,
        "query": _scrub_secret_param_keys(query) if isinstance(query, dict) else None,
    }


register_preview_builder("proxmox.api.get_secret", build_get_secret_preview)
