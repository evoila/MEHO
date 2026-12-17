# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The ``routing`` section of a policy file: the check of the import.

A policy file may hold a ``routing`` section. It maps a category, a
connector or a risk level to login group kinds (``Readers``,
``Operators``, ``Admins``):

.. code-block:: yaml

    routing:
      - match: {category: network}
        approvers: [Operators, Admins]

The section is stored as data. It does not decide who may approve a
request: the one approve rule and the stricter entries under
``approvals`` do (:mod:`meho_backplane.policy.approve_rule`). So the
import does not check who an entry asks.

The import only checks the shape of each entry (:func:`routing_mistakes`):
an unknown category or risk level is a mistake. A file may still name the
old kinds ``SA-Operators`` and ``Approvers``; they are read as
``Operators`` and ``Readers``.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any

from meho_backplane.policy.classification import RISK_LEVELS, Taxonomy

__all__ = ["routing_mistakes"]


def _entry_mistakes(index: int, raw: Mapping[str, Any], taxonomy: Taxonomy) -> list[str]:
    match = raw.get("match") or {}
    category, risk = match.get("category"), match.get("risk")
    mistakes: list[str] = []
    if category is not None and category not in taxonomy.categories:
        known = ", ".join(taxonomy.categories)
        mistakes.append(
            f"`routing[{index}].match.category` `{category}` is not in the taxonomy ({known})."
        )
    if risk is not None and risk not in RISK_LEVELS:
        mistakes.append(
            f"`routing[{index}].match.risk` `{risk}` is not a risk level; use "
            "safe, caution, dangerous or destructive."
        )
    return mistakes


def routing_mistakes(raw_routes: Sequence[Mapping[str, Any]], taxonomy: Taxonomy) -> list[str]:
    """Check the ``routing`` entries of a valid file's stored form.

    An unknown category or risk level is one sentence each. Who an entry
    asks is not checked: the section decides nothing.
    """
    mistakes: list[str] = []
    for index, raw in enumerate(raw_routes):
        mistakes.extend(_entry_mistakes(index, raw, taxonomy))
    return mistakes
