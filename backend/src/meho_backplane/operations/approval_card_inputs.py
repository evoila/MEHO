# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The card of a stored approval request shows no secret input.

MEHO stores the card of a waiting call next to the call. Before it is
stored, :func:`card_without_secret_inputs` replaces three things:

* in the params echo of the card (``params_echo``, and the one inside
  its ``preview``): each secret part of an address
  (:func:`~meho_backplane.redaction.address_secret.hide_address_secrets`);
* in the same echo: the input that the operation hides in a stored
  request (:func:`~meho_backplane.op_classes.declare_hidden_stored_param`);
* in every other text of the card: an input text, or an address inside
  an input text, that the card repeats and that holds a secret part of an
  address (:func:`~meho_backplane.redaction.address_secret.address_texts`).
  The card shows it with the secret part replaced. A card text that holds
  such a secret part in another writing is read by the address rule itself.

What MEHO itself writes on the card keeps its value: who asked, through
which tool and on which per-call host (:data:`_OWN_KEYS`), and the ``grant`` block of a
``preview``, which the approve checks read.

When this changes the ``preview`` of the card, the card says so
(:data:`STORED_PREVIEW_DIFFERS`), and the queue keeps the ``preview`` as it
was built in the encrypted one-time store. The approved run reads that one
(:func:`approved_card`), so it acts on the values of the call as the
caller sent them.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, Final, cast

from meho_backplane.auth.caller_record import CALLER_KIND_KEY
from meho_backplane.auth.client_identity import CLIENT_PAYLOAD_KEY
from meho_backplane.broadcast.events import HIDDEN_PARAM_MARKER
from meho_backplane.op_classes import hidden_stored_param
from meho_backplane.operations._preview import AGENT_REQUESTER_RECORD_KEY, REQUESTER_RECORD_KEY
from meho_backplane.operations.approval_handoff import ApprovalHandoffMissingError
from meho_backplane.operations.approval_resume_checks import CALL_TARGET_KEY
from meho_backplane.operations.grant_approval import CALL_FACTS, call_facts
from meho_backplane.redaction.address_secret import (
    address_texts,
    distinct_keys,
    hide_address_secrets,
    secret_parts,
)

__all__ = [
    "STORED_PREVIEW_DIFFERS",
    "approved_card",
    "card_for_store",
    "card_with_call_facts",
    "card_without_secret_inputs",
    "stored_card_cleaned",
    "stored_preview_differs",
]

_ECHO_KEY: Final = "params_echo"
_PREVIEW_KEY: Final = "preview"

#: The key of a stored card that is ``True`` when the stored ``preview``
#: differs from the one MEHO built. The encrypted one-time store keeps the
#: built one for the first approved run. A later run finds none.
STORED_PREVIEW_DIFFERS: Final = "stored_preview_differs"

#: Card keys that MEHO writes itself. They are no inputs of the call.
_OWN_KEYS: Final = frozenset(
    {
        AGENT_REQUESTER_RECORD_KEY,
        CALL_TARGET_KEY,
        STORED_PREVIEW_DIFFERS,
        CALL_FACTS,
        CALLER_KIND_KEY,
        CLIENT_PAYLOAD_KEY,
        REQUESTER_RECORD_KEY,
    }
)

#: The block of a ``preview`` with the facts the approve checks read.
_GRANT_KEY: Final = "grant"


def _echo_shown(echo: Any, hidden_name: str | None) -> Any:
    """The params echo *echo* as the stored card shows it."""
    if hidden_name is not None and isinstance(echo, Mapping) and hidden_name in echo:
        echo = {**echo, hidden_name: HIDDEN_PARAM_MARKER}
    shown, _ = hide_address_secrets(echo)
    return shown


def _hidden_texts(node: Any, out: dict[str, str]) -> None:
    """Collect every non-empty string value of a declared hidden input for card replacement."""
    if isinstance(node, str):
        if node and node != HIDDEN_PARAM_MARKER:
            out.setdefault(node, HIDDEN_PARAM_MARKER)
    elif isinstance(node, Mapping):
        for value in node.values():
            _hidden_texts(value, out)
    elif isinstance(node, (list, tuple)):
        for item in node:
            _hidden_texts(item, out)


@dataclass(frozen=True)
class _SecretInputs:
    """What the inputs of a call hold that a card must not repeat."""

    #: Each input text with a secret part of an address, each address
    #: inside it, and any declared hidden input text, with its shown form.
    #: The longest text first: a short input may be a part of a long one.
    repeats: Mapping[str, str]
    #: Single-pass matcher for all entries of :attr:`repeats`, or ``None``.
    repeats_re: re.Pattern[str] | None
    #: Single-pass matcher for any secret part itself, or ``None``.
    parts_re: re.Pattern[str] | None

    @classmethod
    def of(cls, *inputs: Any, hidden_value: Any = None) -> _SecretInputs:
        repeats: dict[str, str] = {}
        parts: set[str] = set()
        for node in inputs:
            address_texts(node, repeats)
            secret_parts(node, parts)
        if hidden_value is not None:
            _hidden_texts(hidden_value, repeats)
        ordered = dict(sorted(repeats.items(), key=lambda item: -len(item[0])))
        repeats_re = re.compile("|".join(re.escape(key) for key in ordered)) if ordered else None
        ordered_parts = sorted(parts, key=len, reverse=True)
        parts_re = (
            re.compile("|".join(re.escape(part) for part in ordered_parts))
            if ordered_parts
            else None
        )
        return cls(ordered, repeats_re, parts_re)

    def shown(self, text: str) -> str:
        """*text* as the card shows it.

        A repeated input text shows its shown form in one pass. A text that
        still holds a secret part of an input (the card wrote the address in
        another way) is read by the address rule itself.
        """
        exact = self.repeats.get(text)
        if exact is not None:
            text = exact
        elif self.repeats_re is not None:
            text = self.repeats_re.sub(lambda m: self.repeats[m.group(0)], text)
        if self.parts_re is not None and self.parts_re.search(text) is not None:
            text = hide_address_secrets(text)[0]
        return text


def _without_repeats(node: Any, inputs: _SecretInputs) -> tuple[Any, bool]:
    """*node* with each repeated secret input replaced, and whether one was.

    Reads the values and the text keys of a map, at any depth. A key that
    is no text stays as it is. A map keeps every entry
    (:func:`~meho_backplane.redaction.address_secret.distinct_keys`).
    """
    if isinstance(node, str):
        shown = inputs.shown(node)
        return shown, shown != node
    if isinstance(node, Mapping):
        keys: list[tuple[Any, bool]] = []
        values: list[Any] = []
        for key, value in node.items():
            keys.append(_without_repeats(key, inputs) if isinstance(key, str) else (key, False))
            values.append(_without_repeats(value, inputs))
        if not any(changed for _, changed in (*keys, *values)):
            return node, False
        return dict(zip(distinct_keys(keys), (value for value, _ in values), strict=True)), True
    if isinstance(node, (list, tuple)):
        items = [_without_repeats(item, inputs) for item in node]
        if not any(changed for _, changed in items):
            return node, False
        return [item for item, _ in items], True
    return node, False


def _preview_shown(preview: Any, hidden_name: str | None, inputs: _SecretInputs) -> Any:
    """The ``preview`` of a card as the stored card shows it.

    Its ``grant`` block keeps its value: the approve checks read it.
    """
    shown, _ = _without_repeats(preview, inputs)
    if not isinstance(preview, Mapping):
        return shown
    shown = dict(shown)
    if _GRANT_KEY in preview:
        shown[_GRANT_KEY] = preview[_GRANT_KEY]
    if _ECHO_KEY in preview:
        shown[_ECHO_KEY] = _without_repeats(_echo_shown(preview[_ECHO_KEY], hidden_name), inputs)[0]
    return shown


def card_without_secret_inputs(
    card: dict[str, Any],
    *,
    op_id: str,
    params: Mapping[str, Any] | None,
    resume_parent: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """*card* as MEHO stores it for a call of *op_id* with *params*.

    *resume_parent* is the parent of a step of a multi-step operation; its
    texts count as inputs too. The texts of the params echo count as
    inputs as well, so a card whose call is not at hand any more (a request
    made by an older release) is read the same way. *card* is never changed.
    """
    hidden_name = hidden_stored_param(op_id, params) if params is not None else None
    hidden_value = (
        params.get(hidden_name) if hidden_name is not None and isinstance(params, Mapping) else None
    )
    inputs = _SecretInputs.of(params, resume_parent, card.get(_ECHO_KEY), hidden_value=hidden_value)
    shown: dict[str, Any] = {}
    for key, value in card.items():
        if key in _OWN_KEYS:
            shown[key] = value
        elif key == _ECHO_KEY:
            shown[key] = _without_repeats(_echo_shown(value, hidden_name), inputs)[0]
        elif key == _PREVIEW_KEY:
            shown[key] = _preview_shown(value, hidden_name, inputs)
        else:
            shown[key] = _without_repeats(value, inputs)[0]
    return shown


def card_for_store(
    card: dict[str, Any],
    *,
    op_id: str,
    params: Mapping[str, Any] | None,
    resume_parent: Mapping[str, Any] | None,
) -> tuple[dict[str, Any], Any]:
    """The card of a new request as the row stores it, and the ``preview`` for the store.

    The second value is the ``preview`` as it was built when the stored one
    differs from it, else ``None``. The stored card then carries
    :data:`STORED_PREVIEW_DIFFERS`. The two keys that only the queue
    sets (that one and :data:`~meho_backplane.operations.grant_approval.CALL_FACTS`)
    are not kept when *card* brings them.
    """
    brought = {
        key: value for key, value in card.items() if key not in (STORED_PREVIEW_DIFFERS, CALL_FACTS)
    }
    shown = card_without_secret_inputs(
        brought, op_id=op_id, params=params, resume_parent=resume_parent
    )
    built = brought.get(_PREVIEW_KEY)
    if shown.get(_PREVIEW_KEY) == built:
        return shown, None
    return {**shown, STORED_PREVIEW_DIFFERS: True}, built


def card_with_call_facts(
    card: dict[str, Any], *, op_id: str, params: dict[str, Any] | None
) -> dict[str, Any]:
    """*card* with what the approve checks read from *params*, when a check reads them.

    For a request whose row does not keep the params as the caller sent
    them (:func:`~meho_backplane.operations.grant_approval.call_facts`).
    """
    facts = call_facts(op_id, params)
    return card if facts is None else {**card, CALL_FACTS: facts}


def stored_card_cleaned(
    card: Any,
    *,
    op_id: str,
    params: Mapping[str, Any] | None,
    resume_parent: Mapping[str, Any] | None = None,
) -> dict[str, Any] | None:
    """The card of a stored request with each secret input replaced, or ``None``.

    ``None`` when the card holds no such input, so the row is not written.
    A request made by an older release may hold one. *params* and
    *resume_parent* are the ones on the row, before they are cleaned. A
    card whose ``preview`` this changes carries :data:`STORED_PREVIEW_DIFFERS`.
    """
    if not isinstance(card, dict):
        return None
    shown = card_without_secret_inputs(
        card, op_id=op_id, params=params, resume_parent=resume_parent
    )
    if shown == card:
        return None
    if shown.get(_PREVIEW_KEY) != card.get(_PREVIEW_KEY):
        shown[STORED_PREVIEW_DIFFERS] = True
    return shown


def stored_preview_differs(card: Mapping[str, Any] | None) -> bool:
    """True when the ``preview`` of the stored *card* is not the one MEHO built."""
    return isinstance(card, Mapping) and card.get(STORED_PREVIEW_DIFFERS) is True


def approved_card(
    card: dict[str, Any] | None, from_store: Mapping[str, Any] | None
) -> dict[str, Any] | None:
    """*card* with the ``preview`` as it was built, for the approved run and its checks.

    *from_store* is what the encrypted one-time store kept for the request,
    or ``None``. *card* comes back as it is when its ``preview`` is the one
    that was built.

    Raises:
        ApprovalHandoffMissingError: The stored preview of *card* is not the
            built one, and *from_store* does not hold the built one. The
            run must not act on the stored card.
    """
    if not stored_preview_differs(card):
        return card
    if from_store is None or _PREVIEW_KEY not in from_store:
        raise ApprovalHandoffMissingError("the preview of the approved request is unavailable")
    return {**cast(dict[str, Any], card), _PREVIEW_KEY: from_store[_PREVIEW_KEY]}
