# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The error text of a Kubernetes API error answer has no response headers.

``str()`` of a ``kubernetes_asyncio`` ``ApiException`` starts with the whole
``HTTP response headers`` dump. The 256-character cap of
``extras.exception_message`` then cut the text before the API server's own
message, and the headers could hold a cookie or a token. These tests pin:

* a 400 for a bad ``field_selector`` with large headers shows the status,
  the reason phrase and the ``message`` of the ``Status`` body;
* ``http_status`` and ``upstream_message`` are set, like for an httpx error;
* a body that is not JSON, JSON without a message, an empty body and a
  failure without an answer (status 0) still give a clear text;
* a made-up secret in the headers is in no part of the result, and one in
  the body is redacted;
* a preview builder that raises the error gives the same text in the
  "what else is affected" refusal (B-017).
"""

from __future__ import annotations

import json
from typing import Any

import pytest
from kubernetes_asyncio.client.exceptions import ApiException

from meho_backplane.connectors._shared.k8s_api_error import (
    kubernetes_api_error_text,
    kubernetes_status_message,
)
from meho_backplane.operations._errors import result_connector_error
from meho_backplane.operations._preview import (
    blast_radius_missing_reason,
    preview_failure_reason,
)

# Made-up secrets, built from parts so the secret scanners do not flag them.
_COOKIE_SECRET = "made" + "UpSessionCookie" + "0123456789"
_HEADER_TOKEN = "made" + "UpHeaderToken" + "9876543210"
_BODY_SECRET = "eyJtoken" + "$value!123" + "abcdef"

_SELECTOR_MESSAGE = 'field label not supported: status.bogusfield, "status.bogusfield=1"'


class _Answer:
    """The parts of an aiohttp answer that ``ApiException(http_resp=...)`` reads."""

    def __init__(self, status: int, reason: str, data: Any, headers: dict[str, str]) -> None:
        self.status = status
        self.reason = reason
        self.data = data
        self._headers = headers

    def getheaders(self) -> dict[str, str]:
        return self._headers


def _large_headers() -> dict[str, str]:
    headers = {
        "Audit-Id": "0f3c2a1e-6c1b-4f7e-9d55-3b8e2f1d4c00",
        "Cache-Control": "no-cache, private",
        "Content-Type": "application/json",
        "Set-Cookie": f"session={_COOKIE_SECRET}; Path=/; HttpOnly",
        "X-Debug-Token": _HEADER_TOKEN,
    }
    for index in range(20):
        headers[f"X-Kubernetes-Pf-Flowschema-Uid-{index}"] = "a" * 40
    return headers


def _status_body(**fields: Any) -> bytes:
    body = {"kind": "Status", "apiVersion": "v1", "metadata": {}, "status": "Failure"}
    body.update(fields)
    return json.dumps(body).encode()


def _bad_selector_error() -> ApiException:
    body = _status_body(message=_SELECTOR_MESSAGE, reason="BadRequest", code=400)
    return ApiException(http_resp=_Answer(400, "Bad Request", body, _large_headers()))


def test_the_old_text_loses_the_message_to_the_headers() -> None:
    """The case of the bug: ``str(exc)`` puts the headers before the body."""
    text = str(_bad_selector_error())
    assert "HTTP response headers" in text[:256]
    assert _SELECTOR_MESSAGE not in text[:256]


def test_bad_field_selector_shows_status_reason_and_message() -> None:
    assert kubernetes_api_error_text(_bad_selector_error()) == (
        f"HTTP 400 Bad Request: {_SELECTOR_MESSAGE}"
    )


def test_error_result_carries_the_message_and_no_headers() -> None:
    result = result_connector_error("k8s.pod.list", _bad_selector_error(), 1.0)

    assert result.status == "error"
    assert result.error == "connector_error: ApiException"
    assert result.extras["exception_message"] == f"HTTP 400 Bad Request: {_SELECTOR_MESSAGE}"
    assert result.extras["http_status"] == 400
    assert result.extras["upstream_message"] == _SELECTOR_MESSAGE
    dumped = repr(result.model_dump())
    assert "HTTP response headers" not in dumped
    assert "Set-Cookie" not in dumped
    assert _COOKIE_SECRET not in dumped
    assert _HEADER_TOKEN not in dumped


def test_secret_in_the_body_message_is_redacted() -> None:
    body = _status_body(message="denied; header was Bearer " + _BODY_SECRET, code=403)
    exc = ApiException(http_resp=_Answer(403, "Forbidden", body, _large_headers()))

    result = result_connector_error("k8s.pod.list", exc, 1.0)

    assert result.extras["http_status"] == 403
    assert result.extras["exception_message"].startswith("HTTP 403 Forbidden: denied;")
    dumped = repr(result.model_dump())
    assert _BODY_SECRET not in dumped
    assert _COOKIE_SECRET not in dumped
    assert _HEADER_TOKEN not in dumped


def test_body_that_is_not_json_is_shown_as_text() -> None:
    body = b"<html><body>502 Bad Gateway</body></html>"
    exc = ApiException(http_resp=_Answer(502, "Bad Gateway", body, _large_headers()))

    result = result_connector_error("k8s.pod.list", exc, 1.0)

    assert result.extras["exception_message"] == (
        "HTTP 502 Bad Gateway: <html><body>502 Bad Gateway</body></html>"
    )
    assert result.extras["http_status"] == 502
    assert _COOKIE_SECRET not in repr(result.model_dump())


def test_body_with_bytes_that_are_not_utf8_does_not_raise() -> None:
    exc = ApiException(http_resp=_Answer(500, "Internal Server Error", b"\xff\xfe oops", {}))
    assert kubernetes_api_error_text(exc).startswith("HTTP 500 Internal Server Error: ")
    assert "oops" in kubernetes_api_error_text(exc)


def test_status_body_without_message_uses_its_reason() -> None:
    exc = ApiException(http_resp=_Answer(409, "Conflict", _status_body(reason="AlreadyExists"), {}))
    assert kubernetes_api_error_text(exc) == "HTTP 409 Conflict: AlreadyExists"


@pytest.mark.parametrize(
    ("body", "expected"),
    [
        (None, None),
        (b"", None),
        (b"   ", None),
        ("", None),
        (42, None),
        (b'["a", "list"]', '["a", "list"]'),
        (b'{"message": ""}', '{"message": ""}'),
        (b'{"message": 7}', '{"message": 7}'),
        (b'{"message": "  spaced  "}', "spaced"),
    ],
)
def test_status_message_of_odd_bodies(body: Any, expected: str | None) -> None:
    assert kubernetes_status_message(body) == expected


def test_empty_body_gives_status_and_reason_only() -> None:
    exc = ApiException(http_resp=_Answer(404, "Not Found", b"", _large_headers()))

    result = result_connector_error("k8s.pod.get", exc, 1.0)

    assert result.extras["exception_message"] == "HTTP 404 Not Found"
    assert result.extras["http_status"] == 404
    assert result.extras["upstream_message"] is None


def test_failure_without_an_answer_sets_no_http_status() -> None:
    """The client raises ``ApiException(status=0)`` when no answer came back."""
    exc = ApiException(status=0, reason="Cannot prepare a request message for provided arguments")

    result = result_connector_error("k8s.pod.list", exc, 1.0)

    assert result.extras["exception_message"] == (
        "HTTP 0 Cannot prepare a request message for provided arguments"
    )
    assert "http_status" not in result.extras
    assert "upstream_message" not in result.extras


def test_missing_status_and_reason() -> None:
    assert kubernetes_api_error_text(ApiException()) == "HTTP error"


def test_preview_builder_error_shows_status_and_message_not_headers() -> None:
    """A builder that raises the error: the refusal of the park reads like the call error."""
    reason = preview_failure_reason(_bad_selector_error())

    assert reason == f"ApiException: HTTP 400 Bad Request: {_SELECTOR_MESSAGE}"
    refusal = blast_radius_missing_reason({"preview_unavailable": True, "preview_error": reason})
    assert refusal == f"the preview builder failed: {reason}"
    for text in (reason, refusal):
        assert "HTTP response headers" not in text
        assert _COOKIE_SECRET not in text
        assert _HEADER_TOKEN not in text


def test_preview_builder_error_redacts_a_secret_in_the_body() -> None:
    body = _status_body(message="denied; header was Bearer " + _BODY_SECRET, code=403)
    exc = ApiException(http_resp=_Answer(403, "Forbidden", body, _large_headers()))

    reason = preview_failure_reason(exc)

    assert reason.startswith("ApiException: HTTP 403 Forbidden: denied;")
    assert _BODY_SECRET not in reason
    assert _COOKIE_SECRET not in reason


def test_preview_builder_error_without_an_answer() -> None:
    assert preview_failure_reason(ApiException(status=0, reason="no answer")) == (
        "ApiException: HTTP 0 no answer"
    )
