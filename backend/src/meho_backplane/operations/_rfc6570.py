# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Shared RFC6570 expression-operator vocabulary for ingested-op paths.

A single source of truth for the one RFC6570 (URI Template) detail two
otherwise-decoupled stages of the ingested-op pipeline must agree on:
the set of leading **expression operators** a path-template variable may
carry, and how the *bare* variable name is recovered from an
operator-bearing one.

* The **ingest parser** (:mod:`meho_backplane.operations.ingest.openapi`)
  reads a vendor spec's ``parameters`` and keys each one's JSON-Schema
  property on its name. For an ``in: path`` parameter whose declared
  ``name`` carries an operator -- e.g. VCF Operations-for-Logs declares
  ``{"name": "+path", "in": "path"}`` for the template ``/events/{+path}``
  -- the property must be keyed on the **bare** name (``path``).
* The **path renderer** (:func:`meho_backplane.operations._branches._substitute_path`)
  expands the template at dispatch time, stripping the operator to look
  the value up by the same bare name and choosing the encoding safe-set
  from the operator (reserved expansion for ``+`` / ``#``).

If those two stages used different operator sets the property key and the
lookup key would disagree and the op would be undispatchable (#2003 /
#2066). Sharing this leaf module -- which imports nothing beyond the
standard library, so neither the heavyweight dispatch branch nor the
dependency-free parser is coupled to the other -- makes that drift
impossible by construction.

The operator set is RFC6570 §2.2's expression operators restricted to the
ones that can sensibly head a single-segment path variable:
``+`` (reserved expansion, §3.2.3), ``#`` (fragment), ``.`` (label),
``/`` (path segment), ``;`` (path-style param), ``?`` / ``&`` (form-style
query). The reserved/query operators are not *expanded* specially by the
single-segment substituter, but they are recognised so the operator is
never mistaken for part of the variable name.
"""

from __future__ import annotations

from urllib.parse import unquote

__all__ = [
    "RFC6570_PATH_OPERATORS",
    "has_dot_segment",
    "split_path_operator",
]

# The RFC6570 §2.2 expression operators recognised at the head of a
# single-segment path-template variable. Mirrored verbatim by the
# renderer's ``_PATH_VAR_RE`` character class so the parser and the
# renderer can never disagree on what counts as an operator.
RFC6570_PATH_OPERATORS = "+#./;?&"


def split_path_operator(name: str) -> tuple[str, str]:
    """Split a single leading RFC6570 operator off a path-variable name.

    Mirrors the renderer's ``_PATH_VAR_RE`` capture exactly: at most one
    leading character is consumed as an operator, and only when it is one of
    :data:`RFC6570_PATH_OPERATORS` **and** a non-empty name remains after it.
    A second operator char, or an operator anywhere but the first position,
    stays part of the name; an operator-only token (``"+"``) is treated as the
    whole name, because ``_PATH_VAR_RE``'s ``[^{}]+`` name group requires at
    least one character -- so for ``{+}`` the regex captures operator ``""`` /
    name ``"+"``, and this helper must classify it identically (the module's
    anti-drift invariant).

    >>> split_path_operator("+path")
    ('+', 'path')
    >>> split_path_operator("path")
    ('', 'path')
    >>> split_path_operator("++weird")
    ('+', '+weird')
    >>> split_path_operator("path+")
    ('', 'path+')
    >>> split_path_operator("+")
    ('', '+')

    Returns ``(operator, bare_name)`` where ``operator`` is ``""`` when the
    name carries none.
    """
    if len(name) >= 2 and name[0] in RFC6570_PATH_OPERATORS:
        return name[0], name[1:]
    return "", name


def has_dot_segment(value: str) -> bool:
    """Return ``True`` if *value* carries a ``.`` or ``..`` dot-segment.

    A shared guard for the two RFC6570 reserved-expansion renderers -- the
    ingested ``_substitute_path`` and the typed vRLI ``build_event_query_path``
    -- which keep ``/`` literal so structural slashes reach the appliance
    intact. That literal ``/`` is also the opening for a caller-supplied value
    to inject extra path segments, so before either renderer percent-encodes
    the value it rejects a ``..`` traversal segment and a ``.`` segment. The
    HTTP client removes dot segments when it builds the URL, so a ``.`` value
    (``/users/{id}/sessions`` with ``id="."``) would drop a segment and reach
    a different endpoint than the one the policy check and the approver saw.
    Living beside :data:`RFC6570_PATH_OPERATORS` in this stdlib-only leaf
    keeps both renderers on one definition -- the same anti-drift stance the
    operator set already takes (#2003 / #2066).

    One layer of percent-decoding is applied before the split so an already
    percent-encoded ``%2e%2e`` is caught, not only a literal ``..``. The value
    is then split on ``/`` and each segment tested for an exact ``.`` or
    ``..`` -- the RFC3986 §3.3 dot-segments. A ``..`` embedded in a larger segment (``a..b``,
    ``CONTAINS ..``) is data, not a segment, and is left alone; only a
    standalone ``..`` segment is a traversal, whether it sits at the start
    (``../x``), interior (``x/../y``), end (``x/..``), or is the whole value
    (``..``).

    >>> has_dot_segment("text/CONTAINS error/hostname/CONTAINS vcsa")
    False
    >>> has_dot_segment("../../etc/passwd")
    True
    >>> has_dot_segment("a/../b")
    True
    >>> has_dot_segment("%2e%2e/x")
    True
    >>> has_dot_segment("a..b")
    False
    >>> has_dot_segment(".")
    True
    >>> has_dot_segment("v1.2")
    False
    """
    return any(segment in (".", "..") for segment in unquote(value).split("/"))
