# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Clean secret values from a runner result before it is kept anywhere.

The runner and the central MEHO both call :func:`clean_result`: the runner
before it sends a result or writes it to its retry file or its file of run
commands, the central MEHO before it stores the result. The central MEHO
cleans the answer of a gateway command with :func:`clean_answer` before it
stores it. The answer gets the same cleanup as the
answer of a central check: the connector boundary redaction, then the
default view that hides secret-named fields. The error text is redacted and
shortened like the error text of a central call. No database is needed.
"""

from __future__ import annotations

from meho_backplane.operations._errors import _sanitize_free_text
from meho_backplane.operations._secret_values import hide_secret_values
from meho_backplane.redaction.middleware import apply_connector_boundary_redaction
from meho_backplane.runner.wire import RunnerResult

__all__ = ["clean_answer", "clean_error_text", "clean_result"]


def clean_error_text(text: str) -> str:
    """*text* redacted and shortened like the error text of a central call."""
    return _sanitize_free_text(text)


def clean_answer(
    op_id: str,
    answer: object,
    *,
    connector_id: str | None,
    tenant: str | None,
) -> object:
    """*answer* of the operation *op_id* with its secret values taken out."""
    redacted = apply_connector_boundary_redaction(
        answer, connector_id=connector_id, tenant=tenant, op=op_id
    ).redacted
    return hide_secret_values(op_id, redacted, raw=answer)


def clean_result(
    item: RunnerResult,
    *,
    connector_id: str | None,
    tenant: str | None,
) -> RunnerResult:
    """Return *item* with secret values taken out of its answer and error text."""
    update: dict[str, object] = {}
    if item.result is not None:
        update["result"] = clean_answer(
            item.op_id, item.result, connector_id=connector_id, tenant=tenant
        )
    if item.error:
        update["error"] = clean_error_text(item.error)
    return item.model_copy(update=update) if update else item
