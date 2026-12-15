# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Checks an approved request passes before it runs.

A person approves one call: one target with its connection settings and,
when the request has a preview hash, one exact preview of the request.
Every way an approved request runs (the approve surfaces, the agent's own
resume and the re-run after a failure) compares that with the state now
and refuses to run when it differs:

* :func:`compute_target_hash` hashes the target's connection settings.
  A rename, a new alias, notes or a new detected version do not count;
  only the fields that decide where and how MEHO connects do.

THE ONE RULE OF A TARGET RECORD. Every request records the target of its
own call when it is stored: the target's id (``target_id``), the per-call
host the call NAMED for it, or ``None`` when the call named none
(:data:`CALL_TARGET_KEY`), and the hash of its connection settings with
that host (``target_hash``, :func:`park_time_target_hash`). A step's
request also records the target of its parent the same way
(:func:`target_record`, inside the parent's check value). Every run after
the approval (the agent's wait, the console resume, the re-run, and a
step) loads each target by its recorded id, gives it the recorded host
only when the call named one (:func:`apply_recorded_host`), and runs only
when the hash of that target is the recorded hash
(:func:`target_changed_since_record`, and the compare of the call itself in
:func:`~meho_backplane.operations.approved_run_rights.may_go_ahead`). A
step uses its own record, and its parent its own. When the call named no
host, the stored host at the run is compared, so a changed stored host is
refused. Every reader of a record reads it through :func:`recorded_target`,
and a record that is missing or not of this shape does not run.
* :func:`preview_changed_since_request` builds the preview again and
  compares its hash with the one the request stored.
* :func:`~meho_backplane.operations.approval_object_check.object_changed_since_request`
  builds the approval card again and compares the object it names with
  the card the person approved (its own module).

The refusal results are
:func:`~meho_backplane.operations._errors.result_target_changed_since_approval`
and
:func:`~meho_backplane.operations._errors.result_preview_changed_since_approval`.
"""

from __future__ import annotations

import hashlib
import json
import uuid
from collections.abc import Mapping
from dataclasses import dataclass
from enum import Enum
from typing import TYPE_CHECKING, Any, Final, Literal, TypeGuard

from sqlalchemy import select

from meho_backplane.db.models import ApprovalRequest, Target
from meho_backplane.targets.host_name import is_plain_host_name

if TYPE_CHECKING:
    from sqlalchemy.ext.asyncio import AsyncSession

    from meho_backplane.auth.operator import Operator

__all__ = [
    "BROKEN",
    "CALL_TARGET_KEY",
    "TARGET_HASH_FIELDS",
    "RecordedTarget",
    "TargetShape",
    "apply_recorded_host",
    "call_target_record_ok",
    "card_of",
    "compute_target_hash",
    "named_host",
    "park_time_target_hash",
    "preview_changed_since_request",
    "recorded_parent_target",
    "recorded_request_target",
    "recorded_target",
    "target_changed_since_record",
    "target_hash_of",
    "target_record",
]

#: The key of the approval card that records the call's target:
#: ``{"fqdn": <the per-call host the call named, or None>}``. A request with
#: no such record does not run.
CALL_TARGET_KEY: Final[str] = "call_target"

#: The attribute of a target object, in memory only, that holds the per-call
#: host a call named for it (:func:`named_host`).
_NAMED_HOST: Final[str] = "_meho_named_host"

#: The target fields that decide where and how MEHO connects. A change to
#: any of them after a request was made means the approval no longer
#: covers the run.
TARGET_HASH_FIELDS: Final[tuple[str, ...]] = (
    "product",
    "host",
    "port",
    "fqdn",
    "secret_ref",
    "secret_field_map",
    "auth_model",
    "vpn_required",
    "verify_tls",
    "tls_ca_pin",
    "tls_server_name",
    "extras",
)


def compute_target_hash(values: Mapping[str, Any]) -> str:
    """Return a SHA-256 hex over the :data:`TARGET_HASH_FIELDS` of *values*.

    Same canonical JSON as the params and preview hashes
    (``sort_keys=True``, ``default=str``, compact separators).
    """
    source = {field: values.get(field) for field in TARGET_HASH_FIELDS}
    canonical = json.dumps(source, sort_keys=True, default=str, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _target_values(target: Any) -> dict[str, Any]:
    return {field: getattr(target, field, None) for field in TARGET_HASH_FIELDS}


def target_hash_of(target: Any) -> str:
    """The hash of *target*'s connection settings as they are in memory."""
    return compute_target_hash(_target_values(target))


def named_host(target: Any) -> str | None:
    """The per-call host a call named for *target* (:func:`apply_recorded_host`), or ``None``."""
    host = getattr(target, _NAMED_HOST, None)
    return host if isinstance(host, str) and host else None


def call_target_record_ok(record: Any) -> TypeGuard[Mapping[str, Any]]:
    """True for exactly ``{"fqdn": None or a plain host name}`` (:func:`is_plain_host_name`)."""
    return (
        isinstance(record, Mapping)
        and set(record) == {"fqdn"}
        and is_plain_host_name(record["fqdn"])
    )


@dataclass(frozen=True)
class RecordedTarget:
    """The target a record names: its id, the host its call named or ``None``, and its hash."""

    id: uuid.UUID
    fqdn: str | None
    hash: str


class _Broken(Enum):
    BROKEN = "broken"


#: A record of neither allowed shape: the run is refused with ``target_not_recorded``.
BROKEN: Final = _Broken.BROKEN

#: A record read by :func:`recorded_target`: no target, a target, or broken.
type TargetShape = RecordedTarget | Literal[_Broken.BROKEN] | None


def _record_id(value: Any) -> uuid.UUID | None:
    """The id of a record: a UUID, or the exact text of one; ``None`` for any other value."""
    if isinstance(value, uuid.UUID):
        return value
    if not isinstance(value, str):
        return None
    try:
        parsed = uuid.UUID(value)
    except ValueError:
        return None
    return parsed if str(parsed) == value else None


def recorded_target(target_id: Any, target_hash: Any, call_target: Any) -> TargetShape:
    """The one reading of a target record; every reader of a target id or hash uses it.

    A record has exactly two allowed shapes. ``None``: no target, so no id,
    no hash, and a *call_target* of ``{"fqdn": None}``. A
    :class:`RecordedTarget`: an id (a UUID or its text), a hash that is a
    string and not empty, and a *call_target* of exactly ``{"fqdn": None or
    a plain host name}``. Every other combination is :data:`BROKEN`, and
    nothing runs. It answers for any value of any field and never raises.
    No product path writes a broken record; the rule is for a row changed
    outside MEHO.
    """
    if not call_target_record_ok(call_target):
        return BROKEN
    if target_id is None and target_hash is None and call_target["fqdn"] is None:
        return None
    record_id = _record_id(target_id)
    if record_id is None or not isinstance(target_hash, str) or not target_hash:
        return BROKEN
    return RecordedTarget(record_id, call_target["fqdn"], target_hash)


def card_of(request: ApprovalRequest) -> Mapping[str, Any]:
    """The approval card (``proposed_effect``) of *request*; empty when it is not an object."""
    card = request.proposed_effect
    return card if isinstance(card, Mapping) else {}


def recorded_request_target(request: ApprovalRequest) -> TargetShape:
    """The target record of *request*'s own call (:func:`recorded_target`).

    A card that is not an object has no ``call_target``, so it is broken.
    """
    call_target = card_of(request).get(CALL_TARGET_KEY)
    return recorded_target(request.target_id, request.target_hash, call_target)


def recorded_parent_target(record: Any) -> TargetShape:
    """A step's record of its parent's target: ``None``, or exactly ``{"id", "fqdn", "hash"}``."""
    if record is None:
        return None
    if not isinstance(record, Mapping) or set(record) != {"id", "fqdn", "hash"}:
        return BROKEN
    return recorded_target(record["id"], record["hash"], {"fqdn": record["fqdn"]}) or BROKEN


async def park_time_target_hash(
    session: AsyncSession,
    *,
    tenant_id: uuid.UUID,
    target: Any,
) -> tuple[str | None, str | None]:
    """Hash the connection settings of the call's *target*, and the host the call named.

    Reads the stored columns from the database. When the call named a host
    for *target* (:func:`named_host`), also one that is the stored host,
    that host takes the place of the stored ``fqdn`` in the hash and is
    returned as the second value; else the second value is ``None``.
    Selects plain columns, so a target object already in *session* is not
    touched. ``(None, None)`` when there is no target or no live row for it.
    """
    target_id = getattr(target, "id", None)
    if target_id is None:
        return None, None
    columns = [getattr(Target, field) for field in TARGET_HASH_FIELDS]
    result = await session.execute(
        select(*columns).where(
            Target.id == target_id,
            Target.tenant_id == tenant_id,
            Target.deleted_at.is_(None),
        )
    )
    row = result.first()
    if row is None:
        return None, None
    values = dict(row._mapping)
    host = named_host(target)
    if host is None:
        return compute_target_hash(values), None
    return compute_target_hash({**values, "fqdn": host}), host


def apply_recorded_host(target: Any, host: Any) -> None:
    """Give *target* the per-call *host* a call named, in memory only, and mark it as named."""
    if target is not None and isinstance(host, str) and host:
        target.fqdn = host
        setattr(target, _NAMED_HOST, host)


def target_record(target: Any) -> dict[str, Any] | None:
    """The target of the parent of a step: its id, the host its call named, its hash; ``None``."""
    if getattr(target, "id", None) is None:
        return None
    return {"id": str(target.id), "fqdn": named_host(target), "hash": target_hash_of(target)}


def target_changed_since_record(target: Any, record: RecordedTarget) -> bool:
    """True when *target*, with its recorded host, no longer has the hash of *record*."""
    return target_hash_of(target) != record.hash


async def preview_changed_since_request(
    operator: Operator,
    request: ApprovalRequest,
    target: Any,
    params: dict[str, Any],
) -> bool:
    """True when the request's preview hash differs from a preview built now.

    Only a request that stored a preview hash is checked (a ``destructive``
    request always has one). A preview that does not build counts as
    changed.
    """
    if request.preview_hash is None:
        return False
    from meho_backplane.operations._request_preview import preview_dispatch

    envelope = await preview_dispatch(
        operator=operator,
        connector_id=request.connector_id,
        op_id=request.op_id,
        target=target,
        params=params,
    )
    if envelope.get("status") != "ok":
        return True
    return envelope.get("preview_hash") != request.preview_hash
