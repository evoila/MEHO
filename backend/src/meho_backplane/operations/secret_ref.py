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
:func:`~meho_backplane.op_classes.declare_secret_ref_params`.
"""

from __future__ import annotations

from typing import Final

from meho_backplane.op_classes import declare_secret_ref_params

__all__ = ["SECRET_REF_MARKER", "declare_secret_ref_inputs", "secret_ref_inputs"]

SECRET_REF_MARKER: Final[str] = "x-meho-secret-ref"
"""The schema keyword that marks an input naming a secret MEHO reads from Vault."""


def _has_mark(schema: object) -> bool:
    if isinstance(schema, dict):
        if schema.get(SECRET_REF_MARKER) is True:
            return True
        return any(_has_mark(value) for value in schema.values())
    if isinstance(schema, list):
        return any(_has_mark(item) for item in schema)
    return False


def secret_ref_inputs(op_id: str, parameter_schema: object) -> frozenset[str]:
    """The names of the top-level inputs of *parameter_schema* that carry the mark.

    An input counts when the mark is on it or anywhere inside it. A mark
    MEHO cannot tie to one top-level input (on the schema itself, or in a
    ``oneOf`` next to the inputs) raises :class:`ValueError`, so the
    operation does not register with a mark that does nothing.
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
