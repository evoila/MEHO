# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The ``approvals`` part of a policy file: stricter approvals.

The part is in the install's file and in a tenant's file::

    approvals:
      levels:
        dangerous: Admin           # a dangerous request needs an Admin
      operations:
        - op_id: kb.create         # a registered op id or a named action
          approver: Admin          # Operator, Admin or Platform Admin
          preview: true            # the card must show a preview

* ``levels`` maps a risk level to the lowest role that may approve it. A
  role lower than the default (:data:`DEFAULT_APPROVER`) is refused.
* ``operations`` lists operations that always wait, for every caller. The
  named role or a higher one approves. ``preview: true`` needs a preview on
  the approval card. An entry names a registered op id or one of MEHO's own
  named actions (:mod:`meho_backplane.policy.named_actions`).
* A tenant's entry may only be stricter than the install's entry.

:func:`stricter_approvals` and :func:`operation_rule_for` read the stored
parts of both files. No decision of MEHO reads them in this version.

Pure functions; no database, no settings.
"""

from __future__ import annotations

from collections.abc import Collection, Mapping
from dataclasses import dataclass, field
from typing import Annotated, Any, Final, Literal

import structlog
from pydantic import BaseModel, ConfigDict, Field, StrictBool, ValidationError

from meho_backplane.operations.attribute_rules import LEVELS
from meho_backplane.policy.classification import Scope
from meho_backplane.policy.named_actions import NAMED_ACTIONS

__all__ = [
    "APPROVER_ROLES",
    "DEFAULT_APPROVER",
    "NOT_READABLE",
    "ROLES",
    "NotReadable",
    "OperationRule",
    "PolicyApprovals",
    "Role",
    "Stricter",
    "approvals_diff",
    "approvals_mistakes",
    "higher_role",
    "not_readable_in",
    "operation_rule_for",
    "stricter_approvals",
]

Role = Literal["Reader", "Operator", "Admin", "Platform Admin"]

#: The four default roles, lowest first.
ROLES: Final[tuple[Role, ...]] = ("Reader", "Operator", "Admin", "Platform Admin")

#: The roles an entry can name. A Reader never approves.
APPROVER_ROLES: Final[tuple[Role, ...]] = ROLES[1:]

#: The lowest role that may approve each level when no entry is stricter.
DEFAULT_APPROVER: Final[Mapping[str, Role]] = {
    "safe": "Operator",
    "caution": "Operator",
    "dangerous": "Operator",
    "destructive": "Admin",
}

_ROLES_TEXT: Final[str] = ", ".join(APPROVER_ROLES)

_log = structlog.get_logger(__name__)


class PolicyApprovalOperation(BaseModel):
    """``approvals.operations[]``: one operation that always waits."""

    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)

    op_id: Annotated[str, Field(min_length=1)]
    approver: Annotated[str, Field(min_length=1, max_length=63)]
    preview: StrictBool = False


class PolicyApprovals(BaseModel):
    """``approvals``: stricter approvals by level and by operation.

    The values are checked by :func:`approvals_mistakes`.
    """

    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)

    levels: dict[str, str] | None = Field(default=None, max_length=len(LEVELS))
    operations: list[PolicyApprovalOperation] | None = Field(default=None, max_length=500)


@dataclass(frozen=True)
class OperationRule:
    """One operation that always waits; *approver* or a higher role approves it.

    ``not_readable`` names the stored policy whose part cannot be read
    (``the install``, ``this tenant``, or both), else it is empty. MEHO
    cannot tell whether that part names the operation, so it acts as if the
    part said the strictest thing: every call waits, and only a Platform
    Admin may approve.
    """

    op_id: str
    approver: Role
    preview: bool
    not_readable: str = ""


@dataclass(frozen=True)
class Stricter:
    """The stricter approvals that count for one request.

    ``levels`` holds the lowest role by level, only where an entry is
    stricter than the default. ``operation`` is the rule of the request's
    operation, or ``None``. ``not_readable`` names the stored policy whose
    part cannot be read (``the install``, ``this tenant``, or both), else it
    is empty. MEHO then acts as if the part said the strictest thing: only a
    Platform Admin may approve
    (:func:`~meho_backplane.policy.approve_rule.may_approve`).
    """

    levels: Mapping[str, Role] = field(default_factory=dict)
    operation: OperationRule | None = None
    not_readable: str = ""

    @property
    def not_readable_in(self) -> str:
        """The stored policy whose part cannot be read, or ``""`` when every part is read."""
        if self.not_readable:
            return self.not_readable
        return self.operation.not_readable if self.operation is not None else ""


def higher_role(a: Role, b: Role) -> Role:
    """The higher of two roles."""
    return a if ROLES.index(a) >= ROLES.index(b) else b


# ---------------------------------------------------------------------------
# The checks of a file
# ---------------------------------------------------------------------------


def _part(document: Any) -> Mapping[str, Any]:
    part = document.get("approvals") if isinstance(document, Mapping) else None
    return part if isinstance(part, Mapping) else {}


def _level_mistakes(levels: Mapping[str, Any]) -> list[str]:
    mistakes: list[str] = []
    for level, role in levels.items():
        path = f"`approvals.levels.{level}`"
        if level not in LEVELS:
            mistakes.append(
                f"{path} is not a risk level; use safe, caution, dangerous or destructive."
            )
        elif role not in ROLES:
            mistakes.append(f"{path} `{role}` is not a role; use {_ROLES_TEXT}.")
        elif ROLES.index(role) < ROLES.index(DEFAULT_APPROVER[level]):
            mistakes.append(
                f"{path} is {role}, lower than the default ({DEFAULT_APPROVER[level]}). "
                "An entry can only raise the role that approves."
            )
    return mistakes


def _operation_mistakes(
    operations: list[Mapping[str, Any]], known_op_ids: Collection[str]
) -> list[str]:
    mistakes: list[str] = []
    seen: dict[str, int] = {}
    for index, entry in enumerate(operations):
        path = f"`approvals.operations[{index}]"
        op_id, approver = entry["op_id"], entry["approver"]
        if approver not in APPROVER_ROLES:
            mistakes.append(
                f"{path}.approver` `{approver}` is not a role that approves; use {_ROLES_TEXT}."
            )
        if op_id not in known_op_ids and op_id not in NAMED_ACTIONS:
            mistakes.append(
                f"{path}.op_id` `{op_id}` is not a registered operation and not one of "
                f"MEHO's own named actions ({', '.join(NAMED_ACTIONS)})."
            )
        if op_id in seen:
            mistakes.append(
                f"{path}.op_id` repeats `approvals.operations[{seen[op_id]}]`; list each "
                "operation once."
            )
        else:
            seen[op_id] = index
    return mistakes


def _looser_than_install(part: Mapping[str, Any], install: Mapping[str, Any]) -> list[str]:
    mistakes: list[str] = []
    install_levels = install.get("levels") or {}
    for level, role in (part.get("levels") or {}).items():
        floor = install_levels.get(level)
        if floor in ROLES and role in ROLES and ROLES.index(role) < ROLES.index(floor):
            mistakes.append(
                f"`approvals.levels.{level}` is {role}, lower than the install's policy "
                f"({floor}). A tenant's file can only be stricter."
            )
    install_ops = {e.get("op_id"): e for e in install.get("operations") or [] if _is_map(e)}
    for index, entry in enumerate(part.get("operations") or []):
        floor_entry = install_ops.get(entry["op_id"])
        if floor_entry is None:
            continue
        floor = floor_entry.get("approver")
        role = entry["approver"]
        if floor in ROLES and role in ROLES and ROLES.index(role) < ROLES.index(floor):
            mistakes.append(
                f"`approvals.operations[{index}].approver` is {role}, lower than the "
                f"install's policy ({floor}) for `{entry['op_id']}`. A tenant's file can "
                "only be stricter."
            )
        if floor_entry.get("preview") is True and entry.get("preview") is not True:
            mistakes.append(
                f"`approvals.operations[{index}].preview` is false, but the install's "
                f"policy needs a preview for `{entry['op_id']}`. A tenant's file can only "
                "be stricter."
            )
    return mistakes


def _is_map(value: Any) -> bool:
    return isinstance(value, Mapping)


def approvals_mistakes(
    document: Mapping[str, Any],
    *,
    scope: Scope,
    install_document: Mapping[str, Any] | None,
    known_op_ids: Collection[str],
) -> list[str]:
    """The mistakes of the ``approvals`` part of *document*, a valid file's stored form.

    *known_op_ids* are the op ids of the operations the file can match. For
    a tenant's file, *install_document* is the install's stored policy.
    """
    if scope == "tenant" and isinstance(
        _readable(install_document, "install:approvals"), NotReadable
    ):
        return [
            "The install's stored approvals part cannot be read, so MEHO cannot check "
            "this file against it. A Platform Admin imports a readable install policy first."
        ]
    if "approvals" not in document:
        return []
    part = _part(document)
    mistakes = _level_mistakes(part.get("levels") or {})
    mistakes.extend(_operation_mistakes(list(part.get("operations") or []), known_op_ids))
    if scope == "tenant" and not mistakes:
        mistakes.extend(_looser_than_install(part, _part(install_document)))
    return mistakes


def approvals_diff(before: Any, after: Any) -> dict[str, Any]:
    """The ``approvals`` part of the import diff: added, changed and removed entries.

    A level entry has the key ``levels.<level>``, an operation entry the key
    ``operations.<op_id>``. It is ``{}`` when neither side has an entry.
    """
    old, new = _entries(_part(before)), _entries(_part(after))
    if not old and not new:
        return {}
    return {
        "approvals": {
            "added": [{"key": k, "value": v} for k, v in new.items() if k not in old],
            "changed": [
                {"key": k, "before": old[k], "after": v}
                for k, v in new.items()
                if k in old and old[k] != v
            ],
            "removed": [{"key": k, "value": v} for k, v in old.items() if k not in new],
        }
    }


def _entries(part: Mapping[str, Any]) -> dict[str, Any]:
    levels = part.get("levels")
    out: dict[str, Any] = {
        f"levels.{level}": role
        for level, role in (levels.items() if isinstance(levels, Mapping) else ())
    }
    operations = part.get("operations")
    for entry in operations if isinstance(operations, list) else ():
        if _is_map(entry):
            out[f"operations.{entry.get('op_id')}"] = dict(entry)
    return out


# ---------------------------------------------------------------------------
# The readers of the stored parts
# ---------------------------------------------------------------------------


class NotReadable:
    """The answer of the reader for a stored part it cannot read. It is not "no part"."""

    def __repr__(self) -> str:
        return "NOT_READABLE"


#: The one :class:`NotReadable` value.
NOT_READABLE: Final[NotReadable] = NotReadable()


def _names_only_known_values(part: PolicyApprovals) -> bool:
    """True when every level, role and approver of *part* is one MEHO knows."""
    for level, role in (part.levels or {}).items():
        if level not in LEVELS or role not in ROLES:
            return False
    return all(entry.approver in APPROVER_ROLES for entry in part.operations or [])


def _readable(document: Any, place: str) -> PolicyApprovals | NotReadable | None:
    """The stored part at *place*: the part, ``None`` when there is none, or :data:`NOT_READABLE`.

    A part that the model refuses, or that names a level, a role or an
    approver MEHO does not know, cannot be read: MEHO cannot tell what it
    says. That answer is its own, never "no part".
    """
    part = document.get("approvals") if isinstance(document, Mapping) else None
    if part is None:
        return None
    try:
        readable = PolicyApprovals.model_validate(part)
    except ValidationError:
        readable = None
    if readable is not None and _names_only_known_values(readable):
        return readable
    _log.warning(
        "policy_approvals_not_readable",
        place=place,
        message=(
            f"MEHO cannot read the stored part at {place}, so every call waits and only a "
            "Platform Admin may approve until a Platform Admin stores the policy file again."
        ),
    )
    return NOT_READABLE


def _levels_of(part: PolicyApprovals | None) -> dict[str, Role]:
    levels = (part.levels if part is not None else None) or {}
    return {
        level: role
        for level, role in levels.items()
        if level in LEVELS
        and role in ROLES
        and ROLES.index(role) > ROLES.index(DEFAULT_APPROVER[level])
    }


def _operation_of(part: PolicyApprovals | None, op_id: str) -> OperationRule | None:
    for entry in (part.operations if part is not None else None) or []:
        if entry.op_id == op_id and entry.approver in APPROVER_ROLES:
            return OperationRule(op_id, entry.approver, entry.preview)
    return None


def _not_readable_in(install_part: object, tenant_part: object) -> str:
    """The stored policies whose part cannot be read, in words, or ``""``."""
    places = [
        name
        for name, part in (("the install", install_part), ("this tenant", tenant_part))
        if isinstance(part, NotReadable)
    ]
    return " and ".join(places)


def not_readable_in(install_document: Any, tenant_document: Any) -> str:
    """The stored policies whose approvals part cannot be read, in words, or ``""``.

    ``the install``, ``this tenant``, or both. Use it where only this fact
    counts; it decides nothing by itself.
    """
    parts = (
        ("the install", _readable(install_document, "install:approvals")),
        ("this tenant", _readable(tenant_document, "tenant:approvals")),
    )
    return " and ".join(name for name, part in parts if isinstance(part, NotReadable))


def stricter_approvals(install_document: Any, tenant_document: Any) -> Stricter:
    """The stricter approvals by level of the two stored policies; the higher role wins.

    The result has no ``operation``: take it from :func:`operation_rule_for`
    (``dataclasses.replace(stricter, operation=...)``). When a stored part
    cannot be read, ``not_readable`` names it.
    """
    install_part = _readable(install_document, "install:approvals")
    tenant_part = _readable(tenant_document, "tenant:approvals")
    if isinstance(install_part, NotReadable) or isinstance(tenant_part, NotReadable):
        return Stricter(not_readable=_not_readable_in(install_part, tenant_part))
    install = _levels_of(install_part)
    tenant = _levels_of(tenant_part)
    merged = dict(install)
    for level, role in tenant.items():
        merged[level] = higher_role(merged[level], role) if level in merged else role
    return Stricter(levels=merged)


def operation_rule_for(
    op_id: str, install_document: Any, tenant_document: Any
) -> OperationRule | None:
    """The rule of *op_id* in the two stored policies, or ``None``.

    When both name it, the higher role approves, and a preview is needed
    when either one asks for it. When a stored part cannot be read, the
    answer is the strictest rule there could be, with ``not_readable``: MEHO
    cannot tell whether the part names *op_id*, so every call waits and only
    a Platform Admin may approve.
    """
    install_part = _readable(install_document, "install:approvals")
    tenant_part = _readable(tenant_document, "tenant:approvals")
    if isinstance(install_part, NotReadable) or isinstance(tenant_part, NotReadable):
        not_readable = _not_readable_in(install_part, tenant_part)
        return OperationRule(op_id, "Platform Admin", preview=False, not_readable=not_readable)
    install = _operation_of(install_part, op_id)
    tenant = _operation_of(tenant_part, op_id)
    if install is None or tenant is None:
        return install or tenant
    return OperationRule(
        op_id, higher_role(install.approver, tenant.approver), install.preview or tenant.preview
    )
