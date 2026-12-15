# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""What each topology graph write does, in plain words, for its approval request.

The handlers are in :mod:`meho_backplane.connectors.topology.ops`. Each
text says what the call changes in MEHO's topology graph and what MEHO
checks first (:mod:`meho_backplane.operations.effect_sentence`).
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any, Final

from meho_backplane.connectors.topology.ops import (
    TOPOLOGY_ANNOTATE_OP_ID,
    TOPOLOGY_BULK_IMPORT_OP_ID,
    TOPOLOGY_CREATE_NODE_OP_ID,
    TOPOLOGY_DELETE_NODE_OP_ID,
    TOPOLOGY_UNANNOTATE_OP_ID,
)
from meho_backplane.operations.effect_sentence import register_effect_sentence

__all__ = ["register_topology_effect_sentences"]

_IN_MEHO: Final = "It sends nothing to any target. MEHO cannot undo this change."
_REFUSED: Final = "When a check fails, MEHO refuses the call and changes nothing."


def _link(params: Mapping[str, Any]) -> str:
    return f"{params.get('from_name')} {params.get('kind')} {params.get('to_name')}"


def _annotate(params: Mapping[str, Any]) -> str:
    return (
        "MEHO checks that the two nodes are in MEHO's topology graph. "
        f"{_REFUSED} Otherwise it adds the link '{_link(params)}' to the graph. "
        "When the link is there, MEHO replaces its "
        "note and its evidence link with the ones of this call, and a link that MEHO found "
        f"by itself becomes one that a person owns. {_IN_MEHO}"
    )


def _bulk_import(params: Mapping[str, Any]) -> str:
    rows = params.get("rows")
    count = len(rows) if isinstance(rows, list) else 0
    return (
        f"MEHO checks each of the {count} rows. {_REFUSED} Otherwise it writes the {count} "
        "rows to MEHO's topology graph in one step. Each row adds a link, or changes the "
        f"link that is there, as topology.annotate does. {_IN_MEHO}"
    )


def _create_node(params: Mapping[str, Any]) -> str:
    name, kind = params.get("name"), params.get("kind")
    return (
        f"MEHO checks that {kind} is a valid kind name, and that MEHO's topology graph does "
        f"not hold the node '{name}' of that kind more than once. {_REFUSED} Otherwise it "
        f"adds the node '{name}' of kind {kind} to the graph. "
        "When that node is there, MEHO writes the note and the evidence "
        "link of this call onto it, and a node that MEHO found by itself becomes one that "
        f"a person owns. {_IN_MEHO}"
    )


def _delete_node(params: Mapping[str, Any]) -> str:
    return (
        f"MEHO checks that the node {params.get('node_id')} is in MEHO's topology graph, "
        "that MEHO did not find it by itself, that it does not belong to a target and that "
        f"no live link still uses it. {_REFUSED} Otherwise it deletes the node from the "
        f"graph, with its stale links and their notes. {_IN_MEHO}"
    )


def _unannotate(params: Mapping[str, Any]) -> str:
    edge_id = params.get("edge_id")
    which = f"the link {edge_id}" if edge_id else f"the link '{_link(params)}'"
    return (
        f"MEHO checks that {which} is in MEHO's topology graph and that MEHO did not find "
        f"it by itself. {_REFUSED} Otherwise it deletes the link from the graph. A link "
        "that MEHO found by itself and that this link had replaced is shown again. "
        f"{_IN_MEHO}"
    )


def register_topology_effect_sentences() -> None:
    """Register the sentence of each topology graph write."""
    register_effect_sentence(TOPOLOGY_ANNOTATE_OP_ID, _annotate)
    register_effect_sentence(TOPOLOGY_BULK_IMPORT_OP_ID, _bulk_import)
    register_effect_sentence(TOPOLOGY_CREATE_NODE_OP_ID, _create_node)
    register_effect_sentence(TOPOLOGY_DELETE_NODE_OP_ID, _delete_node)
    register_effect_sentence(TOPOLOGY_UNANNOTATE_OP_ID, _unannotate)
