# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The answer check every Prometheus ``/api/v1`` read goes through.

Prometheus, Thanos Query and Mimir wrap every ``/api/v1`` answer in
``{"status": "success", "data": ...}``. An error comes with a 4xx or 5xx
status and is raised before this check. A 200 answer that is empty, is not a
JSON object, or has another ``status`` is not a Prometheus answer: a proxy
page, a broken backend, or the wrong service on the port. Such an answer is
refused, so no op turns it into an empty list or a zero count.

The error text is fixed. It never holds the answer body, the path, or the
query, which can carry values a caller or the server put there.
"""

from __future__ import annotations

from typing import Any

__all__ = ["PrometheusAnswerError", "success_envelope"]


class PrometheusAnswerError(ValueError):
    """A 200 answer that is not a Prometheus success envelope.

    Subclasses :class:`ValueError` so the dispatcher's ``connector_error``
    branch shows the fixed message.
    """


def success_envelope(payload: Any) -> dict[str, Any]:
    """Return *payload* when it is a JSON object with ``status == "success"``.

    Raises :class:`PrometheusAnswerError` for anything else. The ``{}`` that
    an empty body parses to fails too: it has no ``status``.
    """
    if not isinstance(payload, dict) or payload.get("status") != "success":
        raise PrometheusAnswerError(
            "prometheus answered with a body that is not a success envelope "
            '(a JSON object with "status": "success"); the answer is not used'
        )
    return payload
