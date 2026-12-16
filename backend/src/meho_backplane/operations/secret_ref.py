# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The rule for an input that names a secret in Vault for MEHO to read.

Some operations take a Vault reference from the caller, for example the
guest login of one VM, or the Vault copy of a value to compare with. The
input that holds it carries the schema keyword ``x-meho-secret-ref: true``,
on the input itself or anywhere inside it.

A call that sets such an input waits for a person on every call: no
standing grant, no agent rule and no run approval covers it. Its approval
card runs no preview, check or warning of the connector, so MEHO reads
the named secret only in the call a person approved. A call that leaves
the input out keeps the rules of the operation.

MEHO reads the keyword when a typed or multi-step operation is registered
(:func:`~meho_backplane.operations.typed_register.register_typed_operation`)
and hands the marked inputs to
:func:`~meho_backplane.op_classes.declare_secret_ref_params`. Each call
also reads the keyword from the schema of the looked-up operation
(:func:`call_sets_secret_ref`), so an operation loaded from the database
without its registration waits too. The mark is ``true`` or ``false``;
any other value is an error, and at call time it makes every call wait.
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from functools import lru_cache
from typing import TYPE_CHECKING, Any, Final

from meho_backplane.op_classes import declare_secret_ref_params, secret_ref_params, sets_one_of

if TYPE_CHECKING:
    from meho_backplane.db.models import EndpointDescriptor

__all__ = [
    "SECRET_REF_MARKER",
    "call_sets_secret_ref",
    "declare_secret_ref_inputs",
    "has_mark",
    "marked_inputs",
    "secret_ref_inputs",
]

SECRET_REF_MARKER: Final[str] = "x-meho-secret-ref"
"""The schema keyword that marks an input naming a secret MEHO reads from Vault."""


def _has_mark(schema: object) -> bool:
    """True when *schema* carries the mark ``true``.

    Walks the whole schema, so a mark that is not a bool raises wherever
    it sits.
    """
    if isinstance(schema, dict):
        mark = schema.get(SECRET_REF_MARKER, False)
        if not isinstance(mark, bool):
            raise ValueError(f"{SECRET_REF_MARKER} must be true or false, not {mark!r}")
        inside = [_has_mark(value) for value in schema.values()]
        return mark or any(inside)
    if isinstance(schema, list):
        return any([_has_mark(item) for item in schema])  # noqa: C419 - visit every item
    return False


def has_mark(schema: object) -> bool:
    """True when *schema* carries the mark ``true``, on itself or anywhere inside it.

    A mark that is not ``true`` or ``false`` counts as no mark here; the
    caller reads such a schema through :func:`marked_inputs` first.
    """
    try:
        return _has_mark(schema)
    except ValueError:
        return False


def secret_ref_inputs(op_id: str, parameter_schema: object) -> frozenset[str]:
    """The names of the top-level inputs of *parameter_schema* that carry the mark.

    An input counts when the mark is on it or anywhere inside it. A mark
    MEHO cannot tie to one top-level input (on the schema itself, or in a
    ``oneOf`` next to the inputs) raises :class:`ValueError`, so the
    operation does not register with a mark that does nothing. So does a
    mark that is not ``true`` or ``false``.
    """
    if not _has_mark(parameter_schema):
        return frozenset()
    schema = parameter_schema if isinstance(parameter_schema, dict) else {}
    properties = schema.get("properties")
    if not isinstance(properties, dict):
        properties = {}
    names = frozenset(name for name, sub in properties.items() if _has_mark(sub))
    rest = {key: value for key, value in schema.items() if key != "properties"}
    if not names or _has_mark(rest):
        raise ValueError(
            f"op {op_id!r} has {SECRET_REF_MARKER} outside a top-level input; "
            "put the mark on the input that names the secret"
        )
    return names


def declare_secret_ref_inputs(op_id: str, parameter_schema: object) -> None:
    """Give the marked inputs of *parameter_schema* the rule of this module."""
    names = secret_ref_inputs(op_id, parameter_schema)
    if names:
        declare_secret_ref_params(op_id, names)


@lru_cache(maxsize=1024)
def _inputs_of_schema_text(op_id: str, schema_text: str) -> frozenset[str] | None:
    try:
        return secret_ref_inputs(op_id, json.loads(schema_text))
    except ValueError:
        return None


def marked_inputs(descriptor: EndpointDescriptor) -> frozenset[str] | None:
    """The marked inputs of *descriptor*, or ``None`` when its mark is broken.

    The inputs its registration declared, plus the inputs its own
    ``parameter_schema`` marks. The second part needs no registration, so
    a row read from the database counts as well. The answer for one
    schema is kept in memory.
    """
    names = secret_ref_params(descriptor.op_id)
    schema: Any = getattr(descriptor, "parameter_schema", None)
    if not isinstance(schema, Mapping) or not schema:
        return names
    try:
        text = json.dumps(schema, sort_keys=True)
    except (TypeError, ValueError):
        return None
    from_schema = _inputs_of_schema_text(descriptor.op_id, text)
    if from_schema is None:
        return None
    return names | from_schema


def call_sets_secret_ref(descriptor: EndpointDescriptor, params: object) -> bool:
    """True when a call of *descriptor* with *params* sets a marked input.

    A broken mark (one that is not ``true`` or ``false``, or that sits
    outside a top-level input) counts as set: such a call waits.
    """
    names = marked_inputs(descriptor)
    return names is None or sets_one_of(params, names)
