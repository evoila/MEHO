# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Shared limits and text helpers of the result builders.

Part of :mod:`meho_backplane.operations._errors`.
"""

from __future__ import annotations

from typing import Final

from meho_backplane.auth.store_errors import (
    hide_store_address,
    log_store_error,
    text_without_store_detail,
)
from meho_backplane.redaction.engine import redact
from meho_backplane.redaction.resolver import get_default_policy
from meho_backplane.redaction.secret_fields import scrub_secret_fields_in_text

#: Cap on the exception-message length recorded in the ``connector_error``
#: extras payload. A misbehaving connector could embed a credential into
#: a stringified exception; 256 chars is enough for an operator to
#: recognise the failure shape while capping the leak surface. The cap
#: is the *second* line of defence -- :func:`_sanitize_free_text` runs
#: the Tier-1 redactor over the text first, so a credential inside the
#: first 256 chars does not ride the envelope in cleartext.
_EXC_MESSAGE_CAP: int = 256


#: Cap on ``extras["upstream_message"]`` and on the faultstring in
#: ``extras["upstream_fault"]`` (#3567). An upstream error body is the
#: vendor's own diagnosis, and a vim fault often puts the useful text past
#: the first 256 chars, so the 256-char :data:`_EXC_MESSAGE_CAP` cut it to
#: a useless fragment. 2 KB fits a full vim faultstring and still bounds a
#: pathological body. Redaction still runs before this cap.
_UPSTREAM_MESSAGE_CAP: int = 2048


#: Fail-closed placeholder when Tier-1 redaction itself is unavailable
#: on the never-raises error path. Returning the raw text instead would
#: reintroduce exactly the passthrough this sanitizer exists to close.
_TEXT_WITHHELD: str = "<diagnostic text withheld: redaction unavailable>"


#: What joins the vendor's text to the end of an ``error`` summary. The
#: dispatcher finds the vendor's part by these markers when it hides the
#: vendor's text of an operation that sends a secret (#4854,
#: :mod:`meho_backplane.operations._vendor_text`).
UPSTREAM_SAID: Final = " Upstream said: "


VAULT_SAID: Final = " Vault said: "


#: ``extras`` key and value that say: the ``exception_message`` is a sentence
#: MEHO or a connector wrote itself (the error type has the
#: :class:`~meho_backplane.connectors.base.ConnectorOwnMessage` mark).
MESSAGE_SOURCE_KEY: Final = "message_source"


MESSAGE_SOURCE_MEHO: Final = "meho"


def _sanitize_free_text(text: str, *, cap: int = _EXC_MESSAGE_CAP) -> str:
    """Tier-1-redact, then length-cap, one free-text diagnostic string.

    Every ``str(exc)`` / upstream-body line a result builder emits
    (``extras["exception_message"]``, ``extras["upstream_message"]``,
    ``extras["detail"]``, and the ``error`` summary tails built from
    them) passes through here before landing in the response/audit
    envelope. Redaction runs **before** the cap: capping first could
    truncate a secret mid-value into a fragment the patterns no longer
    match, leaving cleartext behind.

    The packaged default policy (credential-shaped patterns only -- no
    UUID/IP/FQDN rules, so hosts and IDs stay legible for diagnosis) is
    pinned via :func:`get_default_policy`, deliberately bypassing the
    resolver's override table: an operator-registered shadow-mode or
    narrowed policy must not silently disable redaction on the error
    path. Fail-closed: if redaction itself errors, the text is withheld
    entirely -- this is a never-raises path and an unredacted fallback
    would be the leak.

    *cap* defaults to :data:`_EXC_MESSAGE_CAP`; upstream body text passes
    the larger :data:`_UPSTREAM_MESSAGE_CAP` (#3567).

    The configured secret store address (full address and host) is replaced
    with a fixed mark, so no text of a store error shows where the store is.

    Before the Tier-1 pass, the value of each quoted secret-named pair is
    replaced (``"password": "..."`` in a vendor's JSON error body, #5031):
    the Tier-1 patterns need the name right before the ``:`` and do not see
    it behind a quote.
    """
    try:
        redacted = redact(
            hide_store_address(scrub_secret_fields_in_text(text)), get_default_policy()
        ).redacted
    except Exception:  # fail-closed: never leak, never raise on the error path
        return _TEXT_WITHHELD
    if not isinstance(redacted, str):  # pragma: no cover -- str in, str out
        return _TEXT_WITHHELD
    if len(redacted) > cap:
        return redacted[:cap] + "...<truncated>"
    return redacted


def connector_failure_text(exc: BaseException, *, op_id: str, cap: int = _EXC_MESSAGE_CAP) -> str:
    """Return what an answer may show of a connector's error, and log the store's part.

    The dispatcher's ``connector_error``, the target probe and target
    discovery use this, so a store error reads the same in all three.
    """
    log_store_error(exc, op_id=op_id)
    return _sanitize_free_text(text_without_store_detail(exc), cap=cap)
