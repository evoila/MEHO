# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Secret values in a dispatch answer: what the caller sees, what the audit row stores.

Two jobs, both run by the dispatcher right after the connector-boundary
redaction:

* :func:`hide_secret_values` builds the default view of an answer. For an
  operation in :data:`_VALUE_HIDING_OPS` (a Vault secret read, the guest
  environment read, the Proxmox secret read) every value is hidden and
  only the names stay. For any other operation, values under
  secret-shaped key names are hidden, numbers included, except the fields
  the operation declared as plain
  (:func:`register_plain_fields`). A secret-named field inside a text value
  (a JSON or YAML file in a string) is hidden in the text too
  (:func:`~meho_backplane.redaction.secret_text.hide_secret_text`). The
  caller of every operation gets this view unless a person or a service
  principal passes ``reveal_secret: true``. An operation that makes a new
  credential gets this view too.
* :func:`reveal_hidden_values` builds the answer of a reveal: the redacted
  answer, with every value the default view hides put back as the
  connector returned it. The redaction of the other fields stays.
  ``reveal_secret`` is a dispatch control, not a parameter of the
  operation: :func:`split_reveal_secret` takes it off the params before
  they are hashed, checked and handed to the connector, and
  :func:`with_reveal_secret` puts it back on the params an approval
  request stores, so an approved run keeps the choice.
* :func:`fingerprint_hidden_values` builds the copy of the raw answer that
  goes to ``audit_log.raw_payload``. Every value that differs between the
  raw answer and the default view is replaced by a keyed fingerprint
  (HMAC-SHA256 under the server key, the same key as the audit params
  hash). Equal values give equal fingerprints inside one install, so an
  auditor can still tell that two rows held the same value.
* :func:`without_caller_only_fields` builds the copy of an answer that MEHO
  stores (the audit row's raw copy, the stored answer of a background
  run). A field the operation declared as caller-only
  (:func:`register_caller_only_fields`) is replaced by one fixed mark,
  :data:`CALLER_ONLY_VALUE_MARK`. The caller gets the field; no stored
  copy holds it.
* :func:`without_caller_only_inputs` does the same for the inputs of a call
  that the operation declared caller-only (:func:`register_caller_only_inputs`).
  The operation gets the input; the saved copy of the call holds the mark.
"""

from __future__ import annotations

import json
from collections.abc import Callable, Iterable, Mapping, Sequence
from typing import Any, Final

from meho_backplane.broadcast.events import scrub_secret_named_values
from meho_backplane.operations._audit import reveal_secret_var
from meho_backplane.operations._validate import compute_audit_digest_hash
from meho_backplane.operations.reveal_console_only import REVEAL_RULE_TEXT
from meho_backplane.redaction.secret_text import hide_secret_text_leaves

__all__ = [
    "CALLER_ONLY_VALUE_MARK",
    "FINGERPRINT_PREFIX",
    "REVEAL_NOT_IN_BACKGROUND",
    "REVEAL_SECRET_PARAM",
    "SECRET_VALUE_PLACEHOLDER",
    "asks_reveal",
    "fingerprint_hidden_values",
    "fingerprint_value",
    "fingerprinted_paths",
    "has_caller_only_fields",
    "hide_secret_values",
    "hides_secret_values",
    "plain_fields_of",
    "register_caller_only_fields",
    "register_caller_only_inputs",
    "register_plain_fields",
    "register_reveal_refused",
    "reveal_hidden_values",
    "reveal_requested",
    "split_reveal_secret",
    "with_reveal_secret",
    "without_caller_only_fields",
    "without_caller_only_inputs",
]

#: What a hidden value of a secret read is replaced with.
SECRET_VALUE_PLACEHOLDER: Final[str] = "[REDACTED:secret_value]"

#: Start of a fingerprint in ``audit_log.raw_payload``.
FINGERPRINT_PREFIX: Final[str] = "[FINGERPRINT:hmac-sha256:"

#: What a caller-only field is replaced with in every copy MEHO stores.
CALLER_ONLY_VALUE_MARK: Final[str] = "[NOT_STORED:caller_only]"

#: The dispatch control a person or a service principal sets to get the
#: hidden values of an answer back.
REVEAL_SECRET_PARAM: Final[str] = "reveal_secret"

#: The answer to a call that sets both ``reveal_secret: true`` and
#: ``async: true``. A reveal call cannot run in the background, and it
#: shows values only on a value page of the web console.
REVEAL_NOT_IN_BACKGROUND: Final[str] = (
    f"`reveal_secret: true` cannot be used with `async: true`. {REVEAL_RULE_TEXT} "
    "Send the call again without `reveal_secret`."
)

_MISSING: Final[object] = object()


def _hide_all(node: Any) -> Any:
    """Replace every leaf of *node* with the placeholder; keep keys and list sizes."""
    if isinstance(node, Mapping):
        return {str(key): _hide_all(value) for key, value in node.items()}
    if isinstance(node, Sequence) and not isinstance(node, (str, bytes, bytearray)):
        return [_hide_all(item) for item in node]
    return SECRET_VALUE_PLACEHOLDER


def _is_kv_version(value: Any) -> bool:
    """True for the ``version`` of a deleted version: a whole number or ``null``."""
    return value is None or (isinstance(value, int) and not isinstance(value, bool))


def _hide_kv_data(answer: Any, raw: Any) -> Any:
    """``vault.kv.read``: keep the key names under ``data``, hide every value.

    ``version`` stays when it is a whole number or ``null``; any other
    ``version`` is hidden like a value under ``data``, as one value: no key
    and no item of it is left. The other fields carry no secret and stay.
    An answer of another shape is hidden whole, with the same rule for
    ``version``.

    A deleted version answers with ``data: null`` and its version number:
    it has no value to hide. This answer stays as it is, only in its exact
    shape: the two fields ``data`` and ``version`` and no other, ``data``
    is ``null``, and ``version`` is a whole number or ``null``.
    """
    del raw
    if (
        isinstance(answer, Mapping)
        and set(answer) == {"data", "version"}
        and answer["data"] is None
        and _is_kv_version(answer["version"])
    ):
        return {"data": None, "version": answer["version"]}
    if not isinstance(answer, Mapping):
        return _hide_all(answer)
    if isinstance(answer.get("data"), Mapping):
        shown, _ = scrub_secret_named_values(
            {key: value for key, value in answer.items() if key != "data"}, hide_numbers=True
        )
        shown["data"] = {str(key): SECRET_VALUE_PLACEHOLDER for key in answer["data"]}
    else:
        shown = _hide_all(answer)
    if "version" in answer and not _is_kv_version(answer["version"]):
        shown["version"] = SECRET_VALUE_PLACEHOLDER
    return shown


def _hide_env_value(entry: Any) -> Any:
    """``NAME=value`` becomes ``NAME=<placeholder>``; anything else is hidden whole."""
    if isinstance(entry, str) and "=" in entry:
        name, _, _value = entry.partition("=")
        return f"{name}={SECRET_VALUE_PLACEHOLDER}"
    return SECRET_VALUE_PLACEHOLDER


def _env_entries(answer: Mapping[str, Any], raw: Any) -> list[Any]:
    """The ``variables`` entries whose names are kept: the raw ones when they line up.

    A free-text rule may have replaced a whole ``DB_PASSWORD=...`` entry in
    the redacted answer, name included. The raw answer still has the name.
    """
    redacted_entries: list[Any] = answer["variables"]
    if isinstance(raw, Mapping) and isinstance(raw.get("variables"), list):
        raw_entries: list[Any] = raw["variables"]
        if len(raw_entries) == len(redacted_entries):
            return raw_entries
    return redacted_entries


def _hide_env_values(answer: Any, raw: Any) -> Any:
    """``vmware.composite.vm.guest.env.read``: keep the variable names, hide the values."""
    if not isinstance(answer, Mapping) or not isinstance(answer.get("variables"), list):
        return _hide_all(answer)
    shown, _ = scrub_secret_named_values(
        {key: value for key, value in answer.items() if key != "variables"}, hide_numbers=True
    )
    shown["variables"] = [_hide_env_value(entry) for entry in _env_entries(answer, raw)]
    return shown


def _hide_every_value(answer: Any, raw: Any) -> Any:
    """``proxmox.api.get_secret``: keep the keys and list sizes, hide every value.

    The answer can be a file read inside a guest or a stored login, and no
    field name tells which value is the secret.
    """
    del raw
    return _hide_all(answer)


#: Operations whose answer is made of secret values. By default the caller
#: gets the names only.
_VALUE_HIDING_OPS: Final[dict[str, Callable[[Any, Any], Any]]] = {
    "proxmox.api.get_secret": _hide_every_value,
    "vault.kv.read": _hide_kv_data,
    "vmware.composite.vm.guest.env.read": _hide_env_values,
}


def hides_secret_values(op_id: str) -> bool:
    """True when the default answer of *op_id* holds names and no values."""
    return op_id in _VALUE_HIDING_OPS


#: Per operation, the fields whose name looks like a secret but whose value
#: is not one. Filled at import time by the connector modules and by a
#: connector package's registrar, like the preview builders.
_PLAIN_FIELDS: Final[dict[str, frozenset[str]]] = {}


#: Per operation, the top-level answer fields that only the caller gets.
#: Filled at import time by the connector modules.
_CALLER_ONLY_FIELDS: Final[dict[str, frozenset[str]]] = {}

#: Per operation, the top-level inputs that no saved copy of a call keeps.
_CALLER_ONLY_INPUTS: Final[dict[str, frozenset[str]]] = {}


#: The operations that never show a value, so a call may not ask for one
#: (:func:`register_reveal_refused`).
_REVEAL_REFUSED: set[str] = set()


def register_reveal_refused(op_id: str) -> None:
    """Declare that *op_id* never shows a value: a ``reveal_secret`` call is refused.

    For such an op, :func:`split_reveal_secret` leaves the flag in the
    params, so the op's schema (``additionalProperties: false``) refuses the
    call with ``invalid_params``.
    """
    _REVEAL_REFUSED.add(op_id)


def split_reveal_secret(
    params: dict[str, Any], op_id: str | None = None
) -> tuple[dict[str, Any], bool]:
    """Return *params* without ``reveal_secret``, and whether it was set.

    The flag is not a parameter of the operation: it stays off the params
    hash, off the schema check and off the connector call. Without the
    flag *params* is returned as is. For an *op_id* that never shows a
    value (:func:`register_reveal_refused`) the flag stays in *params* and
    counts as not set, so the schema check refuses it.
    """
    if REVEAL_SECRET_PARAM not in params or op_id in _REVEAL_REFUSED:
        return params, False
    reveal_secret = bool(params[REVEAL_SECRET_PARAM])
    without = {key: value for key, value in params.items() if key != REVEAL_SECRET_PARAM}
    return without, reveal_secret


def asks_reveal(params: object) -> bool:
    """True when *params* (the ``params`` of a call) set ``reveal_secret`` to a true value."""
    return isinstance(params, Mapping) and bool(params.get(REVEAL_SECRET_PARAM))


def reveal_requested() -> bool:
    """True inside a call whose caller asked for the hidden values.

    The dispatcher sets this only for a ``reveal_secret: true`` call that it
    lets run: a call that does not come from a console value page is refused
    before the connector is called. A
    connector that must hide a value before it cuts a text reads this to
    keep the value whole when the text is not cut, so the reveal can give
    it back.
    """
    return reveal_secret_var.get() is True


def with_reveal_secret(params: dict[str, Any]) -> dict[str, Any]:
    """Return a copy of *params* with ``reveal_secret: true`` set."""
    return {**params, REVEAL_SECRET_PARAM: True}


def register_plain_fields(op_id: str, field_names: Iterable[str]) -> None:
    """Declare the fields of *op_id* that hold no secret although their name says so.

    The default view of every answer hides the value under a secret-shaped
    field name (``password``, ``token``, ``api_key``, ...). Some operations
    return such a name with a plain value: ``password_expires_at`` is a
    date, ``secret_id_ttl`` a number of seconds, ``image_pull_secrets`` a
    list of names, ``token`` in the RKE2 posture read the mode and owner of
    the token file. A connector, built-in or from a package, declares them
    here, and the view keeps each one with its whole value, at every depth
    of the answer. A field that is not declared stays hidden, so a
    forgotten declaration never shows a secret. Registering again replaces
    the earlier set.
    """
    _PLAIN_FIELDS[op_id] = frozenset(str(name) for name in field_names)


def plain_fields_of(op_id: str) -> frozenset[str]:
    """The declared plain fields of *op_id*; empty when none were declared."""
    return _PLAIN_FIELDS.get(op_id, frozenset())


def register_caller_only_fields(op_id: str, field_names: Iterable[str]) -> None:
    """Declare the top-level answer fields of *op_id* that no stored copy keeps.

    The caller gets these fields in the answer. The audit row's raw copy and
    the stored answer of a background run hold :data:`CALLER_ONLY_VALUE_MARK`
    in their place (:func:`without_caller_only_fields`). An example is the
    one-time handoff of ``secret.handoff.export``: it is not the value, but
    it can fetch the value once. Registering again replaces the earlier set.
    """
    _CALLER_ONLY_FIELDS[op_id] = frozenset(str(name) for name in field_names)


def has_caller_only_fields(op_id: str) -> bool:
    """True when the answer of *op_id* has a field that only the caller gets."""
    return bool(_CALLER_ONLY_FIELDS.get(op_id))


def register_caller_only_inputs(op_id: str, input_names: Iterable[str]) -> None:
    """Declare the top-level inputs of *op_id* that no saved copy of a call keeps.

    The operation gets these inputs. A saved copy of the call holds
    :data:`CALLER_ONLY_VALUE_MARK` in their place
    (:func:`without_caller_only_inputs`). An example is the one-time handoff
    that ``secret.handoff.import`` uses. Registering again replaces the
    earlier set.
    """
    _CALLER_ONLY_INPUTS[op_id] = frozenset(str(name) for name in input_names)


def without_caller_only_inputs(op_id: str, params: Any) -> Any:
    """Return *params* with each caller-only input of *op_id* set to the mark.

    Same rules as :func:`without_caller_only_fields`, for the inputs.
    """
    return _with_mark(_CALLER_ONLY_INPUTS.get(op_id), params)


def without_caller_only_fields(op_id: str, answer: Any) -> Any:
    """Return *answer* with each caller-only field of *op_id* set to the mark.

    Only top-level fields of a mapping answer are replaced; a field the
    answer does not have is not added. Without declared fields, or for an
    answer that is not a mapping, *answer* is returned as is.
    """
    return _with_mark(_CALLER_ONLY_FIELDS.get(op_id), answer)


def _with_mark(names: frozenset[str] | None, mapping: Any) -> Any:
    """*mapping* with each top-level key in *names* set to the mark."""
    if not names or not isinstance(mapping, Mapping):
        return mapping
    return {
        key: CALLER_ONLY_VALUE_MARK if key in names else value for key, value in mapping.items()
    }


def hide_secret_values(op_id: str, answer: Any, *, raw: Any = None) -> Any:
    """Return the default view of *answer* (see the module docstring).

    *answer* is the redacted answer. *raw* is the answer as the connector
    returned it; the guest environment read takes the variable names from
    it, because a free-text rule may have replaced a whole ``NAME=value``
    entry in *answer*.
    """
    hide = _VALUE_HIDING_OPS.get(op_id)
    if hide is not None:
        return hide(answer, raw)
    plain_names = plain_fields_of(op_id)
    shown, _ = scrub_secret_named_values(answer, hide_numbers=True, plain_names=plain_names)
    return hide_secret_text_leaves(shown, plain_names=plain_names)


def reveal_hidden_values(raw: Any, redacted: Any, shown: Any) -> Any:
    """Return *redacted* with every value that *shown* hides put back from *raw*.

    The answer of a ``reveal_secret: true`` by a person or a service
    principal. *shown* is *redacted*
    after :func:`hide_secret_values`. Where the two differ, the default view
    hid a secret field, and the person gets the raw value of that field: a
    free-text rule in the redaction (a PEM block, a token) does not replace
    the value of a field the person asked to see. Where the two are equal,
    the redacted value stays, so the redaction of the other fields holds.
    """
    if isinstance(raw, Mapping) and isinstance(redacted, Mapping) and isinstance(shown, Mapping):
        return {
            key: reveal_hidden_values(raw.get(key, _MISSING), value, shown.get(key, _MISSING))
            for key, value in redacted.items()
        }
    if (
        isinstance(raw, list)
        and isinstance(redacted, list)
        and isinstance(shown, list)
        and len(raw) == len(redacted) == len(shown)
    ):
        return [
            reveal_hidden_values(raw_item, item, shown_item)
            for raw_item, item, shown_item in zip(raw, redacted, shown, strict=True)
        ]
    if raw is _MISSING or (type(redacted) is type(shown) and redacted == shown):
        return redacted
    return raw


def fingerprint_value(value: Any) -> str:
    """One keyed fingerprint of *value* (its canonical JSON)."""
    canonical = json.dumps(value, sort_keys=True, default=str, separators=(",", ":"))
    return f"{FINGERPRINT_PREFIX}{compute_audit_digest_hash(canonical)}]"


def fingerprint_hidden_values(raw: Any, shown: Any) -> Any:
    """Return *raw* with every value that *shown* does not show as a fingerprint.

    *shown* is *raw* after redaction and :func:`hide_secret_values`. The two
    are walked side by side. A leaf that is equal in both stays as it is; a
    leaf or subtree that differs, or that *shown* does not have, becomes one
    fingerprint of its canonical JSON.
    """
    if isinstance(raw, Mapping) and isinstance(shown, Mapping):
        return {
            key: fingerprint_hidden_values(value, shown.get(key, _MISSING))
            for key, value in raw.items()
        }
    if isinstance(raw, list) and isinstance(shown, list) and len(raw) == len(shown):
        return [
            fingerprint_hidden_values(item, other) for item, other in zip(raw, shown, strict=True)
        ]
    if shown is not _MISSING and type(raw) is type(shown) and raw == shown:
        return raw
    return fingerprint_value(raw)


def fingerprinted_paths(node: Any, path: str = "") -> frozenset[str]:
    """Dotted paths of the fingerprints and caller-only marks in a stored raw payload.

    Same path spelling as the redaction manifest (``data.password``,
    ``items.0.token``), so the policy replay can leave out manifest entries
    whose raw value is no longer stored.
    """
    if isinstance(node, str):
        stored_without_value = node.startswith(FINGERPRINT_PREFIX) or node == CALLER_ONLY_VALUE_MARK
        return frozenset({path}) if stored_without_value else frozenset()
    if isinstance(node, Mapping):
        children: Any = ((str(key), value) for key, value in node.items())
    elif isinstance(node, list):
        children = ((str(index), item) for index, item in enumerate(node))
    else:
        return frozenset()
    found: set[str] = set()
    for name, child in children:
        found |= fingerprinted_paths(child, f"{path}.{name}" if path else name)
    return frozenset(found)
