# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The stored facts of one operation, as the read of one operation shows them.

``GET /api/v1/operations/{descriptor_id}``
(:func:`~meho_backplane.operations.meta_tools.describe_descriptor`) shows the
nine facts the policy model reads. They come from
:func:`~meho_backplane.operations.attribute_rules.facts_of`, the same function
the decisions use, so the read never differs from what a decision sees. A
fact that is not stored stays ``null``: nothing is guessed.

For an imported operation the read also says who confirmed the facts of its
group and when. A group that nobody confirmed, and an operation in no group,
have no confirmation.
"""

from __future__ import annotations

from dataclasses import asdict
from datetime import datetime
from typing import TYPE_CHECKING

from pydantic import BaseModel, ConfigDict

from meho_backplane.operations.attribute_rules import Credential, Effect, facts_of

if TYPE_CHECKING:
    from meho_backplane.db.models import EndpointDescriptor, OperationGroup

__all__ = ["FactsConfirmation", "StoredFacts", "facts_confirmation", "stored_facts"]


class StoredFacts(BaseModel):
    """The nine facts the policy model reads. ``null`` means "not stored"."""

    model_config = ConfigDict(frozen=True)

    effect: Effect | None
    credential: Credential | None
    changes_rights: bool | None
    caller_address: bool | None
    cannot_be_undone: bool | None
    runs_caller_code: bool | None
    turns_off_safeguard: bool | None
    interrupts_service: bool | None
    deletes: bool | None


class FactsConfirmation(BaseModel):
    """Who confirmed the facts of an imported operation's group, and when.

    ``confirmed`` is ``false`` when nobody confirmed the group, or when the
    operation is in no group; then ``confirmed_by`` and ``confirmed_at`` are
    ``null``. ``confirmed_by`` is a person's sign-in id, or
    ``pack:<product>/<version>`` when a connector pack confirmed the group.
    """

    model_config = ConfigDict(frozen=True)

    confirmed: bool
    confirmed_by: str | None
    confirmed_at: datetime | None


def stored_facts(descriptor: EndpointDescriptor) -> StoredFacts:
    """The nine facts of *descriptor*, read with :func:`facts_of`."""
    return StoredFacts(**asdict(facts_of(descriptor)))


def facts_confirmation(
    descriptor: EndpointDescriptor, group: OperationGroup | None
) -> FactsConfirmation | None:
    """Who confirmed the group of an imported *descriptor*; ``None`` for any other operation."""
    if descriptor.source_kind != "ingested":
        return None
    if group is None or group.attributes_confirmed_by is None:
        return FactsConfirmation(confirmed=False, confirmed_by=None, confirmed_at=None)
    return FactsConfirmation(
        confirmed=True,
        confirmed_by=group.attributes_confirmed_by,
        confirmed_at=group.attributes_confirmed_at,
    )
