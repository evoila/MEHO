# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Pure helpers for a composite operation that returns a failure instead of raising.

A composite handler can return a plain dict with an ``error``-severity entry
in ``issues[]``. These helpers spot that envelope, keep a bounded part of it
inline, and build its ``error`` line and next step. They read only their
arguments: no database, no network, no audit. Moved out of
:mod:`meho_backplane.operations.dispatcher`, which imports them back.
"""

from __future__ import annotations

from typing import Any

from meho_backplane.db.models import EndpointDescriptor
from meho_backplane.op_classes import CREDENTIAL_OP_CLASSES
from meho_backplane.operations._vendor_text import sends_secret
from meho_backplane.operations.op_class_of import descriptor_op_class
from meho_backplane.operations.result_document import json_text_bytes


def _composite_terminal_error_code(descriptor: EndpointDescriptor, envelope: Any) -> str | None:
    """The ``error_code`` when *envelope* is a composite terminal-error envelope, else ``None``.

    #3809: a ``source_kind='composite'`` handler that hits a load-bearing sub-op
    failure **returns** a plain-dict envelope carrying an ``issues[]`` entry with
    ``severity == "error"`` (e.g. ``content_library.subscribed.create``'s
    ``create_error`` / ``datastore_not_found`` / ``ambiguous_datastore``) instead
    of raising. The dispatcher otherwise records that dict on the success path as
    ``result_status='ok'`` / 200, so the failed mutation reads as success. This
    predicate detects the marker so :func:`_execute_and_audit_inner` can re-route
    the envelope through the error-audit path.

    Rule: the signal
    is an ``error``-severity issue, NOT the ``status`` sentinel. The sentinel
    space is unbounded and mixes hard failures with legitimate soft refusals /
    idempotency guards (``rule_exists``, ``not_powered_off``,
    ``no_change_requested``) that must stay ``ok``, so a name-based partition
    would misfire; the ``error``-severity issue is the disciplined,
    author-controlled failure marker, and success / warning envelopes carry only
    ``warning`` / ``info`` issues (a power-on that fails after a successful deploy
    is a ``warning`` on the ``deployed`` envelope, not an ``error``). Scoped to
    ``source_kind='composite'`` so an ingested / typed vendor payload that merely
    contains an ``issues`` key is never reinterpreted. Returns the envelope's
    ``status`` sentinel as the code, or ``"composite_error"`` when it carries none.
    """
    if descriptor.source_kind != "composite":
        return None
    if not isinstance(envelope, dict):
        return None
    issues = envelope.get("issues")
    if not isinstance(issues, list):
        return None
    if not any(_is_error_issue(item) for item in issues):
        return None
    status = envelope.get("status")
    return status if isinstance(status, str) and status else "composite_error"


#: Envelope keys a composite terminal-error result keeps inline, verbatim, when
#: the reducer moved the rest of the envelope behind a result handle.
_TERMINAL_ERROR_INLINE_KEYS: tuple[str, ...] = ("status", "summary")

#: How many ``issues[]`` entries a reduced terminal-error result keeps inline.
#: Matches the reducer's default preview size.
_TERMINAL_ERROR_INLINE_ISSUES = 5

#: Budget for the inline ``issues`` list, in bytes of JSON text measured with
#: :func:`json_text_bytes` (escaped, the way the MCP transport sends it). Half
#: of the reducer's 4 KB inline threshold; the other half is left for the
#: reducer's own summary fields, ``status`` and ``summary``.
_TERMINAL_ERROR_ISSUES_BYTE_BUDGET = 2048

#: Longest string value an inline issue entry may carry, in bytes of JSON text
#: (a non-ASCII character costs six bytes, ``\u00fc``, not one). The same cap
#: as the result's ``error`` line
#: (:data:`~meho_backplane.operations._errors._EXC_MESSAGE_CAP`).
_TERMINAL_ERROR_ISSUE_TEXT_CAP = 256

_TERMINAL_ERROR_TEXT_CUT_MARK = "...<truncated>"


def _is_error_issue(item: Any) -> bool:
    return isinstance(item, dict) and item.get("severity") == "error"


def _cut_text_to_bytes(text: str, cap: int) -> str:
    """Cut *text* so its JSON text, cut mark included, is at most *cap* bytes."""
    if json_text_bytes(text) - 2 <= cap:  # minus the enclosing quotes
        return text
    budget = cap - len(_TERMINAL_ERROR_TEXT_CUT_MARK)
    used = 0
    kept = 0
    for char in text[:cap]:  # every character costs at least one byte
        cost = json_text_bytes(char) - 2
        if used + cost > budget:
            break
        used += cost
        kept += 1
    return text[:kept] + _TERMINAL_ERROR_TEXT_CUT_MARK


def _cap_issue_text(item: Any) -> Any:
    """Return *item* with every string value cut to the inline text cap."""
    if not isinstance(item, dict):
        return item
    return {
        key: _cut_text_to_bytes(value, _TERMINAL_ERROR_ISSUE_TEXT_CAP)
        if isinstance(value, str)
        else value
        for key, value in item.items()
    }


def _bounded_issues(issues: list[Any]) -> dict[str, Any]:
    """A bounded inline view of a terminal-error envelope's ``issues[]``.

    Keeps at most :data:`_TERMINAL_ERROR_INLINE_ISSUES` entries, in their
    original order, choosing the ``error``-severity entries first so the
    reason for the failure is never pushed out by warnings. Every string value
    is cut to :data:`_TERMINAL_ERROR_ISSUE_TEXT_CAP` bytes of JSON text, and
    the list as a whole stays within :data:`_TERMINAL_ERROR_ISSUES_BYTE_BUDGET`
    bytes: entries are added in rank order until the next one would not fit.
    The first ranked entry (the error, when there is one) is always kept so
    the reason for the failure stays visible. ``issues_total`` carries the
    full count so the caller can tell the view from the whole list.
    """
    ranked = [i for i, item in enumerate(issues) if _is_error_issue(item)]
    ranked += [i for i, item in enumerate(issues) if not _is_error_issue(item)]
    kept: dict[int, Any] = {}
    used = 2  # the enclosing brackets
    for index in ranked[:_TERMINAL_ERROR_INLINE_ISSUES]:
        capped = _cap_issue_text(issues[index])
        cost = json_text_bytes(capped) + 1  # plus the separating comma
        if kept and used + cost > _TERMINAL_ERROR_ISSUES_BYTE_BUDGET:
            break
        kept[index] = capped
        used += cost
    return {
        "issues": [kept[index] for index in sorted(kept)],
        "issues_total": len(issues),
    }


def _terminal_error_inline_fields(envelope: dict[str, Any]) -> dict[str, Any]:
    """The failure fields a reduced terminal-error result keeps inline."""
    inline = {key: envelope[key] for key in _TERMINAL_ERROR_INLINE_KEYS if key in envelope}
    issues = envelope.get("issues")
    if isinstance(issues, list):
        inline.update(_bounded_issues(issues))
    return inline


def _composite_error_summary(error_code: str, envelope: dict[str, Any]) -> str:
    """``"<sentinel>: <first error message>"`` for the error result's ``error`` line."""
    issues = envelope.get("issues")
    for item in issues if isinstance(issues, list) else []:
        if isinstance(item, dict) and item.get("severity") == "error":
            message = item.get("message")
            if isinstance(message, str) and message:
                return f"{error_code}: {message}"
    return error_code


def _composite_error_guidance(
    descriptor: EndpointDescriptor, envelope: dict[str, Any]
) -> str | None:
    """The ``guidance`` of a composite terminal-error envelope, for ``extras.remediation``.

    The envelope's ``guidance`` says what to do next (for example the right
    the login likely lacks). It becomes ``extras.remediation``, so the audit
    row of the run keeps it like the next step of a raised error (#7623).
    ``None`` for an operation that sends or handles a secret: an older
    connector could copy vendor text into ``guidance``, and the dispatcher
    never hides a ``remediation`` (the rule of #4854). The envelope has
    passed the error cleanup already.
    """
    op_class = descriptor_op_class(descriptor)
    if op_class in CREDENTIAL_OP_CLASSES or sends_secret(
        descriptor.op_id, descriptor.tags, op_class
    ):
        return None
    guidance = envelope.get("guidance")
    return guidance if isinstance(guidance, str) and guidance else None
