# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Plan, apply, export and history of the policy file (``policy: v1``).

* :func:`build_plan` checks a file and works out what it would change. It
  reads the database and writes nothing. The preview, the validation and
  the import request are this plan.
* :func:`apply_policy` stores the file. It runs after an admin approved
  the import, or at once for an admin in the web console (the
  ``policy.apply`` operation,
  :mod:`meho_backplane.connectors.policy.apply`). It plans again first:
  when the stored policy changed after the plan, nothing is written.
* :func:`export_policy` writes the stored policy as a file. A tenant
  entry that tries to set back an install-wide "always wait" or risk
  level gets a comment that says which part has no effect.
* :func:`list_history` returns the imported files, newest first.

Until a policy for the whole install is imported, the install's policy is
the shipped "small team" file (:func:`builtin_install_document`). It says
what MEHO does without a file, so importing it answers "No change." and the
export of a fresh install is that file.

The import replaces the whole policy of its scope (a tenant, or the
install): an entry that is not in the file is removed. The same file twice,
or a file with the same meaning, is "No change.": nothing waits and no
revision is written.
"""

from __future__ import annotations

import copy
import functools
import json
import uuid
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from importlib.resources import files
from typing import Any, Final

import yaml
from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession

from meho_backplane.db.models import PolicyRevision, TenantPolicy
from meho_backplane.policy.agent_rules_plan import agents_plan
from meho_backplane.policy.approvals_part import approvals_diff, not_readable_in
from meho_backplane.policy.classification import (
    Classification,
    ClassificationEntry,
    Scope,
    Taxonomy,
    classify,
    entries_from_document,
    install_floor_texts,
    taxonomy_from_documents,
)
from meho_backplane.policy.document import (
    MAX_POLICY_BYTES,
    POLICY_VERSION,
    ParsedPolicy,
    canonical_sha256,
    document_of,
    file_sha256,
    normalise_document,
    parse_policy_file,
)
from meho_backplane.policy.limits import limits_diff
from meho_backplane.policy.risk_levels import (
    ExactText,
    exact_texts,
    represent_exact_text,
    risk_levels_mistakes,
    stored_risk_levels,
)
from meho_backplane.policy.store import _lock_tenant_policy, _override_entries_for
from meho_backplane.policy.validate import (
    KnownOp,
    check_document,
    load_known_ops,
    new_risk_or_wait_mistakes,
)

__all__ = [
    "KEEP_REVISIONS",
    "NO_CHANGE",
    "POLICY_CHANGED",
    "POLICY_TOO_LARGE_TO_EXPORT",
    "SMALL_TEAM_PROFILE",
    "PolicyApplyError",
    "PolicyExportError",
    "PolicyPlan",
    "apply_policy",
    "build_plan",
    "builtin_install_document",
    "export_policy",
    "install_limits_sha256",
    "limits_sha256_of",
    "list_history",
    "stored_policy_sha256",
]

#: The answer to a file that changes nothing.
NO_CHANGE: Final[str] = "No change."

#: Why an approved import did not run: the stored policy moved after the plan.
POLICY_CHANGED: Final[str] = (
    "The policy changed after this import was planned. Run the preview again."
)

#: How many imported files MEHO keeps per tenant (and for the install).
KEEP_REVISIONS: Final[int] = 20

#: The packaged policy file the install uses until one is imported.
SMALL_TEAM_PROFILE: Final[str] = "small-team.yaml"

#: The lock key of the install's policy (a tenant id is never all zeros).
_INSTALL_LOCK_ID: Final[uuid.UUID] = uuid.UUID(int=0)


#: Why the export wrote no file: the import could not read it.
POLICY_TOO_LARGE_TO_EXPORT: Final[str] = (
    f"The policy file would be larger than {MAX_POLICY_BYTES // 1024} KiB, the most the import "
    "reads, so nothing is exported and no part is left out. Remove entries that you do not "
    "need, or shorten their texts, then export again."
)


class PolicyApplyError(ValueError):
    """An approved import did not run; the message says why in one sentence."""


class PolicyExportError(ValueError):
    """The export wrote no file; the message says why."""


@dataclass
class PolicyPlan:
    """What a file would change, or why it cannot be imported."""

    scope: Scope
    tenant_id: uuid.UUID | None
    file_sha256: str
    #: The SHA-256 of the stored policy's meaning when the plan was made.
    based_on: str
    mistakes: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    diff: dict[str, Any] | None = None
    document: dict[str, Any] | None = None
    no_change: bool = False


@functools.cache
def _small_team_document() -> dict[str, Any]:
    content = (files("meho_backplane.policy") / "profiles" / SMALL_TEAM_PROFILE).read_bytes()
    parsed = parse_policy_file(content)
    if parsed.model is None:
        raise RuntimeError(f"The shipped {SMALL_TEAM_PROFILE} is not valid: {parsed.mistakes[0]}")
    return document_of(parsed.model)


def builtin_install_document() -> dict[str, Any]:
    """The install's policy while none is imported: the shipped "small team" file."""
    return copy.deepcopy(_small_team_document())


async def _stored_row(
    session: AsyncSession, scope: Scope, tenant_id: uuid.UUID | None
) -> TenantPolicy | None:
    column = TenantPolicy.tenant_id
    where = column.is_(None) if scope == "install" else column == tenant_id
    return (await session.execute(select(TenantPolicy).where(where))).scalar_one_or_none()


async def _stored_document(
    session: AsyncSession, scope: Scope, tenant_id: uuid.UUID | None
) -> dict[str, Any] | None:
    """The stored policy of *scope*; for the install, the built-in file when none is stored."""
    stored = await _stored_row(session, scope, tenant_id)
    if stored is not None:
        return stored.document
    return builtin_install_document() if scope == "install" else None


def _not_readable(scope: str, stored: dict[str, Any] | None) -> bool:
    """True when the stored approvals part of *scope* cannot be read."""
    pair = (stored, None) if scope == "install" else (None, stored)
    return bool(not_readable_in(*pair))


async def stored_policy_sha256(
    session: AsyncSession, scope: Scope, tenant_id: uuid.UUID | None
) -> str:
    """The hash of the stored policy of *scope*: what a plan made now names as ``based_on``."""
    return canonical_sha256(await _stored_document(session, scope, tenant_id))


async def install_limits_sha256(session: AsyncSession) -> str:
    """The hash of the ``limits`` and ``classifications`` of the install's stored policy."""
    return limits_sha256_of(await _stored_document(session, "install", None))


def limits_sha256_of(install: dict[str, Any] | None) -> str:
    """The hash of the ``limits`` and ``classifications`` of the install's policy *install*."""
    document = install or {}
    return canonical_sha256({key: document.get(key) for key in ("limits", "classifications")})


def _stored_name(scope: Scope, tenant_id: uuid.UUID | None) -> str:
    return (
        "the install's stored policy"
        if scope == "install"
        else (f"the stored policy of tenant {tenant_id}")
    )


def _entries_or_note(
    document: dict[str, Any] | None, scope: Scope, name: str, notes: list[str]
) -> list[ClassificationEntry]:
    """The entries of a stored *document*; a bad one adds a note and counts as empty."""
    try:
        return entries_from_document(document, scope=scope)
    except ValueError as exc:
        notes.append(f"{name[:1].upper()}{name[1:]} is not valid: {exc} The import replaces it.")
        return []


@dataclass(frozen=True)
class _Side:
    """The entries and the taxonomy on one side of the diff."""

    entries: list[ClassificationEntry]
    taxonomy: Taxonomy


def _values(result: Classification) -> tuple[Any, ...]:
    return (
        result.category,
        dict(result.labels),
        result.risk,
        result.always_wait,
        result.conflict,
    )


def _match_key(entry: Any) -> str:
    """The key of *entry* in the diff: two different matches never share one.

    Each part is quoted (JSON), so no pattern text can look like another
    part. A stored entry that is not a map, or whose ``match`` is not a
    map, keys on its whole text: the import shows it as removed.
    """
    match = entry.get("match") if isinstance(entry, dict) else None
    if not isinstance(match, dict):
        return json.dumps(["not-valid", entry], sort_keys=True, default=str)
    return json.dumps([match.get(k) or None for k in ("connector", "group", "op")])


def _raw_entries(document: dict[str, Any]) -> list[Any]:
    """The ``classifications`` of *document*; a value that is not a list is no entry."""
    raw = document.get("classifications")
    return list(raw) if isinstance(raw, list) else []


def _counts(raw: Any, scope: Scope, ops: Sequence[KnownOp], changed: set[int]) -> dict[str, Any]:
    """How many operations *raw* matches, and how many of those change.

    Both are ``None`` for a stored entry that is not valid (it matched nothing).
    """
    try:
        probe = entries_from_document({"classifications": [raw]}, scope=scope)[0]
    except (ValueError, IndexError):
        return {"matches": None, "changes": None}
    hits = [i for i, op in enumerate(ops) if probe.matches(op.coords)]
    return {"matches": len(hits), "changes": sum(1 for i in hits if i in changed)}


def _classification_diff(
    before: list[Any],
    after: list[Any],
    *,
    scope: Scope,
    ops: Sequence[KnownOp],
    changed: set[int],
) -> dict[str, list[dict[str, Any]]]:
    old = {_match_key(e): e for e in before}
    new = {_match_key(e): e for e in after}
    out: dict[str, list[dict[str, Any]]] = {"added": [], "changed": [], "removed": []}
    for key, entry in new.items():
        if key not in old:
            out["added"].append({"entry": entry, **_counts(entry, scope, ops, changed)})
        elif normalise_document(old[key]) != normalise_document(entry):
            out["changed"].append(
                {"before": old[key], "after": entry, **_counts(entry, scope, ops, changed)}
            )
    for key, entry in old.items():
        if key not in new:
            out["removed"].append({"entry": entry, **_counts(entry, scope, ops, changed)})
    return out


def _taxonomy_diff(before: dict[str, Any], after: dict[str, Any]) -> dict[str, Any]:
    old_tax, new_tax = before.get("taxonomy") or {}, after.get("taxonomy") or {}
    old_cats, new_cats = old_tax.get("categories") or [], new_tax.get("categories") or []
    changed = []
    if old_tax.get("default") != new_tax.get("default"):
        changed.append(
            {"key": "default", "before": old_tax.get("default"), "after": new_tax.get("default")}
        )
    return {
        "added": [c for c in new_cats if c not in old_cats],
        "changed": changed,
        "removed": [c for c in old_cats if c not in new_cats],
    }


def _binding_key(binding: dict[str, Any]) -> str:
    key = [binding.get("principal") or "person", binding.get("match") or {}]
    return json.dumps(key, sort_keys=True)


def _bindings_diff(
    before: list[dict[str, Any]], after: list[dict[str, Any]]
) -> dict[str, list[dict[str, Any]]]:
    """Added, changed and removed bindings, by login kind and ``match``."""
    old = {_binding_key(b): b for b in before}
    new = {_binding_key(b): b for b in after}
    return {
        "added": [{"entry": b} for k, b in new.items() if k not in old],
        "changed": [
            {"before": old[k], "after": b}
            for k, b in new.items()
            if k in old and normalise_document(old[k]) != normalise_document(b)
        ],
        "removed": [{"entry": b} for k, b in old.items() if k not in new],
    }


def _description_diff(before: dict[str, Any], after: dict[str, Any]) -> dict[str, Any]:
    old, new = before.get("description"), after.get("description")
    if old == new:
        return {"added": [], "changed": [], "removed": []}
    if old is None:
        return {"added": [new], "changed": [], "removed": []}
    if new is None:
        return {"added": [], "changed": [], "removed": [old]}
    return {"added": [], "changed": [{"before": old, "after": new}], "removed": []}


def _routing_diff(before: list[Any], after: list[Any]) -> dict[str, list[dict[str, Any]]]:
    """Routing entries by ``match``: added, changed (other approvers or place), removed."""

    def key(entry: Any) -> str:
        match = entry.get("match") if isinstance(entry, dict) else None
        return json.dumps(match, sort_keys=True)

    old = {key(e): (i, e) for i, e in enumerate(before)}
    new = {key(e): (i, e) for i, e in enumerate(after)}
    out: dict[str, list[dict[str, Any]]] = {"added": [], "changed": [], "removed": []}
    for match, (index, entry) in new.items():
        if match not in old:
            out["added"].append({"entry": entry, "index": index})
        elif old[match] != (index, entry):
            out["changed"].append(
                {"before": old[match][1], "after": entry, "index": index, "was": old[match][0]}
            )
    out["removed"].extend(
        {"entry": entry, "index": index}
        for match, (index, entry) in old.items()
        if match not in new
    )
    return out


def _sides(
    before: dict[str, Any] | None,
    after: dict[str, Any],
    *,
    scope: Scope,
    install_document: dict[str, Any] | None,
    other_entries: Sequence[ClassificationEntry],
    notes: list[str],
    name: str,
) -> tuple[_Side, _Side]:
    old_entries = _entries_or_note(before, scope, name, notes)
    new_entries = entries_from_document(after, scope=scope)
    if scope == "install":
        return (
            _Side(old_entries, taxonomy_from_documents(before, None)),
            _Side(new_entries, taxonomy_from_documents(after, None)),
        )
    base = [
        *_entries_or_note(install_document, "install", "the install's stored policy", []),
        *other_entries,
    ]
    return (
        _Side([*base, *old_entries], taxonomy_from_documents(install_document, before)),
        _Side([*base, *new_entries], taxonomy_from_documents(install_document, after)),
    )


def _build_diff(
    before: dict[str, Any] | None,
    after: dict[str, Any],
    *,
    scope: Scope,
    ops: Sequence[KnownOp],
    old_side: _Side,
    new_side: _Side,
) -> dict[str, Any]:
    changed = {
        i
        for i, op in enumerate(ops)
        if _values(classify(op.coords, old_side.entries, old_side.taxonomy))
        != _values(classify(op.coords, new_side.entries, new_side.taxonomy))
    }
    old = normalise_document(before)
    return {
        "description": _description_diff(old, after),
        "taxonomy": _taxonomy_diff(old, after),
        "classifications": _classification_diff(
            _raw_entries(old),
            _raw_entries(after),
            scope=scope,
            ops=ops,
            changed=changed,
        ),
        "routing": _routing_diff(list(old.get("routing") or []), list(after.get("routing") or [])),
        "bindings": _bindings_diff(
            list(old.get("bindings") or []), list(after.get("bindings") or [])
        ),
        **limits_diff(old, after),
        **approvals_diff(old, after),
        "operations_changed": len(changed),
    }


async def build_plan(
    session: AsyncSession,
    *,
    scope: Scope,
    tenant_id: uuid.UUID | None,
    content: bytes,
    custom_policy: bool = False,
    runs_at_once: bool = True,
) -> PolicyPlan:
    """Check *content* for *scope* and work out what it would change. Writes nothing.

    The diff always shows the ``limits``, ``agents`` and ``approvals`` parts.
    With *custom_policy*, the diff also shows what the personal agent rules let run at once
    (:func:`~meho_backplane.policy.agent_rules_plan.agents_plan`), and a
    ``risk_levels`` part that is not exactly the stored risk-level edits is
    a mistake (:func:`~meho_backplane.policy.risk_levels.risk_levels_mistakes`),
    named next to the mistakes of the other parts. The planned document
    never holds that part: the import changes no edit. With *runs_at_once*
    off (``POST /api/v1/policy/validate``, which shows no diff) the card's
    run lists are not worked out; the mistakes and warnings stay the same.
    """
    before = await _stored_document(session, scope, tenant_id)
    plan = PolicyPlan(
        scope=scope,
        tenant_id=tenant_id,
        file_sha256=file_sha256(content),
        based_on=canonical_sha256(before),
    )
    parsed = parse_policy_file(content, read_risk_levels=custom_policy)
    part_mistakes = (
        await _part_mistakes(session, content, parsed, scope, tenant_id) if custom_policy else []
    )
    if parsed.model is None:
        plan.mistakes = parsed.mistakes + part_mistakes
        return plan
    document = document_of(parsed.model)
    install_document: dict[str, Any] | None = document
    other: list[ClassificationEntry] = []
    if scope == "tenant":
        install_document = await _stored_document(session, "install", None)
        if tenant_id is not None:
            other = await _override_entries_for(session, tenant_id)
    ops = await load_known_ops(session, scope=scope, tenant_id=tenant_id)
    try:
        plan.mistakes = check_document(
            document,
            scope=scope,
            install_document=install_document,
            ops=ops,
            other_entries=other,
        )
    except ValueError as exc:
        plan.mistakes = [f"The install's stored policy is not valid: {exc} Import it again first."]
    plan.mistakes += new_risk_or_wait_mistakes(document, before)
    plan.mistakes += part_mistakes
    if plan.mistakes:
        return plan
    old_side, new_side = _sides(
        before,
        document,
        scope=scope,
        install_document=install_document,
        other_entries=other,
        notes=plan.warnings,
        name=_stored_name(scope, tenant_id),
    )
    plan.document = document
    # A stored part that cannot be read is repaired by any readable file, also
    # one whose hash is the same as the stored one.
    plan.no_change = canonical_sha256(document) == plan.based_on and not _not_readable(
        scope, before
    )
    plan.diff = _build_diff(
        before,
        document,
        scope=scope,
        ops=ops,
        old_side=old_side,
        new_side=new_side,
    )
    sections, warnings = await agents_plan(
        session,
        scope=scope,
        tenant_id=tenant_id,
        before=before,
        document=document,
        install_document=install_document,
        custom_policy=custom_policy,
        runs_at_once=runs_at_once,
    )
    plan.diff.update(sections)
    plan.warnings.extend(warnings)
    return plan


def _summary(diff: dict[str, Any]) -> dict[str, int]:
    return {
        f"{section}_{kind}": len(diff[section][kind])
        for section in (
            "description",
            "taxonomy",
            "classifications",
            "routing",
            "bindings",
            "limits",
            "agents",
            "approvals",
        )
        if section in diff
        for kind in ("added", "changed", "removed")
    }


async def _keep_last_revisions(session: AsyncSession, scope_tenant: uuid.UUID | None) -> None:
    column = PolicyRevision.tenant_id
    where = column.is_(None) if scope_tenant is None else column == scope_tenant
    old_ids = (
        (
            await session.execute(
                select(PolicyRevision.id)
                .where(where)
                .order_by(PolicyRevision.ts.desc(), PolicyRevision.id.desc())
                .offset(KEEP_REVISIONS)
            )
        )
        .scalars()
        .all()
    )
    if old_ids:
        await session.execute(delete(PolicyRevision).where(PolicyRevision.id.in_(old_ids)))


async def apply_policy(
    session: AsyncSession,
    *,
    scope: Scope,
    tenant_id: uuid.UUID | None,
    content: bytes,
    expected_sha256: str,
    based_on: str,
    imported_by: str,
    approved_by: str,
    custom_policy: bool = False,
    check_plan: Callable[[dict[str, Any]], str | None] | None = None,
) -> dict[str, Any]:
    """Store the file after the approval; return what happened.

    Raises :class:`PolicyApplyError` (nothing written) when the file does
    not match its SHA-256, when the stored policy changed after the plan,
    when the file has a mistake now, or when *check_plan* refuses the plan
    made here under the lock (the plan that is saved). The caller owns the
    transaction.
    """
    if file_sha256(content) != expected_sha256:
        raise PolicyApplyError("The file does not match its SHA-256. Run the import again.")
    lock_id = tenant_id if scope == "tenant" and tenant_id is not None else _INSTALL_LOCK_ID
    await _lock_tenant_policy(session, lock_id)
    plan = await build_plan(
        session, scope=scope, tenant_id=tenant_id, content=content, custom_policy=custom_policy
    )
    if plan.based_on != based_on:
        raise PolicyApplyError(POLICY_CHANGED)
    if plan.mistakes or plan.document is None or plan.diff is None:
        raise PolicyApplyError(f"The file cannot be imported now: {plan.mistakes[0]}")
    refusal = None if check_plan is None else check_plan(vars(plan))
    if refusal is not None:
        raise PolicyApplyError(refusal)
    if plan.no_change:
        return {"scope": scope, "applied": False, "message": NO_CHANGE, "revision_id": None}
    scope_tenant = tenant_id if scope == "tenant" else None
    now = datetime.now(UTC)
    stored = await _stored_row(session, scope, tenant_id)
    if stored is None:
        session.add(
            TenantPolicy(
                tenant_id=scope_tenant, document=plan.document, set_by_sub=imported_by, set_at=now
            )
        )
    else:
        stored.document = plan.document
        stored.set_by_sub = imported_by
        stored.set_at = now
    revision = PolicyRevision(
        id=uuid.uuid4(),
        tenant_id=scope_tenant,
        ts=now,
        imported_by_sub=imported_by,
        approved_by_sub=approved_by,
        file_sha256=plan.file_sha256,
        file_text=content.decode("utf-8"),
        document=plan.document,
        diff=plan.diff,
    )
    session.add(revision)
    await session.flush()
    await _keep_last_revisions(session, scope_tenant)
    return {
        "scope": scope,
        "applied": True,
        "message": "The policy file is imported.",
        "revision_id": str(revision.id),
        "summary": _summary(plan.diff),
    }


class _NoAliasDumper(yaml.SafeDumper):  # type: ignore[misc]  # yaml has no stubs here
    """Write each value out: the import refuses anchors and aliases."""

    def ignore_aliases(self, data: Any) -> bool:
        return True


_NoAliasDumper.add_representer(ExactText, represent_exact_text)


def _dump(value: Any) -> str:
    text: str = yaml.dump(
        value, Dumper=_NoAliasDumper, sort_keys=False, allow_unicode=True, default_flow_style=False
    )
    return text


async def _part_mistakes(
    session: AsyncSession,
    content: bytes,
    parsed: ParsedPolicy,
    scope: Scope,
    tenant_id: uuid.UUID | None,
) -> list[str]:
    """The mistakes of the ``risk_levels`` part, also when another part has a mistake."""
    return await risk_levels_mistakes(
        session,
        content=content,
        in_file=parsed.risk_levels_in_file,
        scope=scope,
        tenant_id=tenant_id,
    )


async def _no_effect_notes(
    session: AsyncSession, tenant_id: uuid.UUID | None, entries: list[dict[str, Any]]
) -> dict[int, list[str]]:
    """The parts of tenant entries that the install's policy overrules, by entry index.

    A part is ``always_wait: false`` against an install-wide wait, or a
    ``risk`` below the install's level.
    """
    install_entries = _entries_or_note(
        await _stored_document(session, "install", None),
        "install",
        "the install's stored policy",
        [],
    )
    if not any(e.always_wait or e.risk for e in install_entries):
        return {}
    ops = await load_known_ops(session, scope="tenant", tenant_id=tenant_id)
    coords = [op.coords for op in ops]
    parsed: dict[int, ClassificationEntry] = {}
    for index, raw in enumerate(entries):
        try:
            parsed[index] = entries_from_document({"classifications": [raw]}, scope="tenant")[0]
        except (ValueError, IndexError):
            continue
    both = [*install_entries, *parsed.values()]
    notes: dict[int, list[str]] = {}
    for index, entry in parsed.items():
        texts = install_floor_texts(f"`classifications[{index}]`", entry, coords, both)
        if texts:
            notes[index] = texts
    return notes


async def export_policy(
    session: AsyncSession,
    *,
    scope: Scope,
    tenant_id: uuid.UUID | None,
    custom_policy: bool = False,
) -> str:
    """The stored policy of *scope* as a ``policy: v1`` file (see :func:`_stored_document`).

    The file holds the stored ``limits``, ``agents`` and ``approvals``
    parts. It holds the ``risk_levels`` part with the risk-level edits of
    *scope* (:func:`~meho_backplane.policy.risk_levels.stored_risk_levels`)
    only with *custom_policy*. The file has no ``risk_levels``
    part when *scope* has no risk-level edit. Each text of the part reads
    back exactly as stored (:func:`~meho_backplane.policy.risk_levels.exact_texts`).
    A file larger than the import reads raises
    :class:`PolicyExportError` instead (:data:`POLICY_TOO_LARGE_TO_EXPORT`).
    The export only reads.

    In a tenant's file, each part of an entry that tries to set back an
    "always wait" or a risk level of the install's policy gets a
    ``# Has no effect:`` comment above the entry.

    A tenant's file holds its stored bindings.
    """
    document = normalise_document(await _stored_document(session, scope, tenant_id))
    head: dict[str, Any] = {"policy": POLICY_VERSION}
    for key in ("description", "taxonomy", "limits"):
        if key in document:
            head[key] = document[key]
    routes = list(document.get("routing") or [])
    end = _end_parts(document)
    edits = (
        await stored_risk_levels(session, scope=scope, tenant_id=tenant_id) if custom_policy else []
    )
    if edits:
        end["risk_levels"] = exact_texts(edits)
    entries = list(document.get("classifications") or [])
    if not entries:
        tail = {"routing": routes} if routes else {}
        body = _dump({**head, "classifications": [], **tail})
    else:
        notes = await _no_effect_notes(session, tenant_id, entries) if scope == "tenant" else {}
        body = _dump(head) + _noted("classifications", entries, notes, "Has no effect")
        if routes:
            body += _noted("routing", routes, {}, "")
    rest = _dump(end) if end else ""
    if _room(body, rest) < 0:
        raise PolicyExportError(POLICY_TOO_LARGE_TO_EXPORT)
    return body + rest


def _end_parts(document: dict[str, Any]) -> dict[str, Any]:
    """The stored ``bindings``, ``agents`` and ``approvals`` parts, in file order."""
    return {key: document[key] for key in ("bindings", "agents", "approvals") if document.get(key)}


def _room(*parts: str) -> int:
    """How many bytes the import still accepts next to *parts*."""
    return MAX_POLICY_BYTES - sum(len(part.encode()) for part in parts)


def _noted(key: str, items: list[Any], notes: dict[int, list[str]], label: str) -> str:
    """The list *key* of a policy file, with a ``# <label>:`` comment above each noted item."""
    if not items:
        return _dump({key: []})
    parts = [f"{key}:\n"]
    for index, item in enumerate(items):
        parts.extend(f"# {label}: {note}\n" for note in notes.get(index, []))
        parts.append(_dump([item]))
    return "".join(parts)


async def list_history(
    session: AsyncSession, *, scope: Scope, tenant_id: uuid.UUID | None, limit: int
) -> list[dict[str, Any]]:
    """The imported files of *scope*, newest first."""
    column = PolicyRevision.tenant_id
    where = column.is_(None) if scope == "install" else column == tenant_id
    rows = (
        await session.execute(
            select(PolicyRevision)
            .where(where)
            .order_by(PolicyRevision.ts.desc(), PolicyRevision.id.desc())
            .limit(limit)
        )
    ).scalars()
    return [
        {
            "id": str(row.id),
            "ts": row.ts,
            "scope": scope,
            "imported_by_sub": row.imported_by_sub,
            "approved_by_sub": row.approved_by_sub,
            "file_sha256": row.file_sha256,
            "file": row.file_text,
            "diff": row.diff,
        }
        for row in rows
    ]
