# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Write the setup file of an imported connector.

The setup file holds what people added to an imported connector after the
import: the groups and their texts, and per imported operation its group, its
texts for agents, its category and labels, a stricter risk level or approval,
its on/off state and its nine attributes. It also holds the SHA-256 checksum
of each API file. It never holds the API file, its address, a tenant id, a
login id, a target, a credential or a secret path. Before it answers, it
checks the file with one rule per kind of value
(:func:`_check_no_install_values`). Every check compares a key or a text
as it is written to the file and in one folded form (:func:`_fold`, Unicode
NFKC, then case folding), and folds the names and values it looks for the
same way; a hit in either form counts:

* A key named as a secret field of the connector (its stored secret field
  names), checked by one walk over every key of the file at every depth,
  the format's own field names too. A name counts exactly as stored, and
  also in its form of letters and digits when that form is not empty
  (:func:`_is_secret_field`).
* The unique values of the install: the addresses of the API files, the
  tenant id, the ids and secret paths of the tenant's targets, and the
  login ids of the tenant's people and of the install rows of the
  connector, in any string or key of the file. A value that is a UUID or
  has at least :data:`_LONG_VALUE` characters counts as plain text,
  whatever stands next to it. A shorter one counts
  as a whole word: only a letter, a digit or an accent mark next to it, in
  any script, joins it to a longer word, so ``/tenant-<id>`` holds it and
  ``mañana`` does not hold ``ana``.
* The names of the tenant's targets, in the free texts only, as whole
  words.
* What looks like a credential, in every field of the file: every text at
  any depth passes :func:`~meho_backplane.kb.secret_check.find_secret`
  (the check of an exported knowledge page), and every field as a whole
  passes MEHO's rule for secret-named fields. An attribute of an
  operation whose value is one the format defines for it
  (:class:`~meho_backplane.operations.attribute_rules.OperationFacts`, for
  example ``"credential": "write"``) is not a credential; any other value
  there is checked like any text.

A hit stops the export (:class:`InstallValueInTextError`); MEHO never
changes the text itself.

The agent instructions of an operation go into the file only for a reader
who may read them in the operation detail read (a tenant Admin). For any
other reader the file leaves them out and says so in ``left_out``.

All rows are read in one database snapshot (PostgreSQL ``REPEATABLE READ``),
so a confirmation that commits during the export is in the file whole or
not at all.

The same stored state gives the same bytes: keys are sorted, every list is
sorted, and the file holds no time of the export. The format is in
``docs/codebase/connector-setup-file.md``.
"""

from __future__ import annotations

import dataclasses
import hashlib
import json
import re
import types
import unicodedata
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Final, Literal, Union, get_args, get_origin, get_type_hints
from uuid import UUID

from sqlalchemy import and_, or_, select, text
from sqlalchemy.ext.asyncio import AsyncSession

from meho_backplane.db.models import (
    AuditLog,
    EndpointDescriptor,
    IngestedAuthProfile,
    OperationGroup,
    OperationPolicyOverride,
    SpecProvenance,
    Target,
    TenantPolicy,
)
from meho_backplane.kb.secret_check import find_secret
from meho_backplane.operations.attribute_rules import OperationFacts
from meho_backplane.operations.ingest._internals import ConnectorScope
from meho_backplane.operations.ingest.group_attributes import stored_answers
from meho_backplane.operations.ingest.spec_provenance import load_spec_provenance
from meho_backplane.policy.classification import (
    RISK_LEVELS,
    ClassificationEntry,
    OpCoordinates,
    Scope,
    entries_from_document,
    has_wildcard,
)
from meho_backplane.redaction.secret_fields import scrub_secret_fields

__all__ = [
    "KIND_CREDENTIAL",
    "KIND_SECRET_FIELD",
    "LEFT_OUT_AGENT_INSTRUCTIONS",
    "SETUP_FILE_FORMAT",
    "SETUP_FILE_VERSION",
    "InstallValueInTextError",
    "NoImportedOperationsError",
    "begin_one_snapshot",
    "build_setup_file",
    "render_setup_file",
    "setup_file_name",
]

#: The name of the format, the first key a reader checks.
SETUP_FILE_FORMAT: Final[str] = "meho-connector-setup"
#: The version of the format. A change that a reader of version 1 cannot read raises it.
SETUP_FILE_VERSION: Final[int] = 1

#: The note for an override that turned approval off. It has no reason text.
NOTE_APPROVAL_OFF: Final[str] = "approval_turned_off_at_source"


#: What the check calls a text that MEHO's credential check refuses.
KIND_CREDENTIAL: Final[str] = "what looks like a credential"

#: What the check calls the name or other name of a target.
_KIND_TARGET_NAME: Final[str] = "the name of a target"

#: What the check calls a key named as a secret field of the connector.
KIND_SECRET_FIELD: Final[str] = "a field named as a secret field of the connector"

#: The tables that hold the login id of a person, with the column of the login id.
_LOGIN_ID_COLUMNS: Final[tuple[tuple[Any, Any], ...]] = (
    (AuditLog, AuditLog.operator_sub),
    (SpecProvenance, SpecProvenance.operator_sub),
    (IngestedAuthProfile, IngestedAuthProfile.operator_sub),
    (OperationGroup, OperationGroup.attributes_confirmed_by),
    (OperationPolicyOverride, OperationPolicyOverride.set_by_sub),
    (TenantPolicy, TenantPolicy.set_by_sub),
)
#: Of those, the tables whose rows belong to one connector (product, version, impl id).
_CONNECTOR_TABLES: Final[tuple[Any, ...]] = (
    SpecProvenance,
    IngestedAuthProfile,
    OperationGroup,
    OperationPolicyOverride,
)
#: The start of the confirming id of a connector package; it is no person.
_PACKAGE_ID_PREFIX: Final[str] = "pack:"

#: The ``left_out`` text when the reader may not read the agent instructions.
LEFT_OUT_AGENT_INSTRUCTIONS: Final[str] = "llm_instructions: needs the Admin role"

# One read-only snapshot for the whole export (``REPEATABLE READ``, PG 16
# manual §13.2.2), the form of the topology walk. ``SET TRANSACTION`` must
# be the first statement of the transaction.
_ONE_SNAPSHOT_SQL = text("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")

#: What joins a short unique value to a longer word, besides a letter, digit or mark.
_SHORT_JOINERS: Final[frozenset[str]] = frozenset()
#: What joins a target name to a longer word, besides a letter, digit or mark.
_NAME_JOINERS: Final[frozenset[str]] = frozenset("_-")
#: A unique value with at least this many characters counts as plain text inside any string.
_LONG_VALUE: Final[int] = 16

#: The audit row of a login setup of a connector; its payload names the secret fields.
_PROFILE_STAMP_PATH: Final[str] = "meho_connector_profile_stamp"
#: The payload fields of that row that list secret field names.
_STAMP_SECRET_FIELDS: Final[tuple[str, ...]] = ("secret_fields", "previous_secret_fields")


class NoImportedOperationsError(LookupError):
    """The connector has no imported operation, so it has no setup file."""

    def __init__(self, connector_id: str) -> None:
        super().__init__(
            f"connector {connector_id!r} has no imported operations, so it has no setup file."
        )
        self.connector_id = connector_id


class InstallValueInTextError(ValueError):
    """A text the export would write holds a value of this install or a credential.

    *where* is always the place in the file (``operation 3 of the file``,
    ``group 2 of the file``, ``the connector part of the file``, ``the
    file``), never a path, a key or a text of the file. *field* is the
    top-level field of that place (``llm_instructions``), *kind* what was
    found (``an API file address``). Neither the value nor a key inside the
    field is in the message. *field* is ``None`` when the key that holds the
    value is that field's own name: then the message names no field, so it
    never repeats a secret field name.
    """

    def __init__(self, *, where: str, field: str | None, kind: str) -> None:
        if field is None:
            message = (
                f"In {where}, a field name of the setup file is a secret field name of the "
                "connector. MEHO keeps the secret field names of every login setup of the "
                "connector, earlier ones too, so a new name does not remove it. This connector "
                "cannot be exported as a setup file."
            )
        else:
            message = (
                f"The text {field} of {where} holds {kind}, which a setup file must not carry. "
                "Correct the text and export again."
            )
        super().__init__(message)
        self.where = where
        self.field = field
        self.kind = kind


@dataclass(frozen=True)
class _Classified:
    category: str | None
    labels: dict[str, str]


def setup_file_name(connector_id: str) -> str:
    """The download name: the connector id, each character outside ``[A-Za-z0-9._-]`` as ``_``."""
    safe = re.sub(r"[^A-Za-z0-9._-]", "_", connector_id)
    return f"{safe}.meho-setup.json"


def render_setup_file(content: Mapping[str, Any]) -> bytes:
    """The bytes of the file: sorted keys, two-space indent, one newline at the end."""
    return (json.dumps(content, sort_keys=True, indent=2, ensure_ascii=False) + "\n").encode()


def _schema_sha256(schema: Mapping[str, object] | None) -> str:
    text = json.dumps(schema or {}, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(text.encode()).hexdigest()


def _utc_text(value: datetime) -> str:
    moment = value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)
    return moment.isoformat()


async def begin_one_snapshot(session: AsyncSession) -> None:
    """Make the rest of *session*'s transaction read one snapshot.

    Call it before any other statement of the transaction. On PostgreSQL it
    sets ``REPEATABLE READ READ ONLY``; SQLite (the unit tests) has one
    writer and reads one state anyway.
    """
    conn = await session.connection()
    if conn.dialect.name == "postgresql":
        await session.execute(_ONE_SNAPSHOT_SQL)


def _confirmed(group: OperationGroup) -> dict[str, str] | None:
    """When and by which kind the attributes were confirmed; never the login id."""
    if group.attributes_confirmed_by is None or group.attributes_confirmed_at is None:
        return None
    kind = (
        "connector_package"
        if group.attributes_confirmed_by.startswith(_PACKAGE_ID_PREFIX)
        else "person"
    )
    return {"at": _utc_text(group.attributes_confirmed_at), "by": kind}


def _scope_clauses(model: Any, scope: ConnectorScope) -> list[Any]:
    """The rows of exactly *scope*: its product, version, impl id and tenant."""
    tenant = (
        model.tenant_id.is_(None) if scope.tenant_id is None else model.tenant_id == scope.tenant_id
    )
    return [
        model.product == scope.product,
        model.version == scope.version,
        model.impl_id == scope.impl_id,
        tenant,
    ]


def _visible(column: Any, tenant_id: UUID | None) -> Any:
    """The install's rows and, with a tenant, that tenant's rows."""
    if tenant_id is None:
        return column.is_(None)
    return or_(column.is_(None), column == tenant_id)


def _merge(found: Iterable[tuple[str | None, Mapping[str, object] | None]]) -> _Classified:
    """Later values win: the category is replaced, labels are added key by key."""
    category: str | None = None
    labels: dict[str, str] = {}
    for found_category, found_labels in found:
        if found_category is not None:
            category = found_category
        if isinstance(found_labels, Mapping):
            labels.update({str(k): str(v) for k, v in found_labels.items()})
    return _Classified(category=category, labels=labels)


async def _entries(
    session: AsyncSession, tenant_id: UUID | None, connector_id: str
) -> list[ClassificationEntry]:
    """The classification entries that name exactly this connector and one group or operation.

    The install's document and, with a tenant, the tenant's. An entry with
    a wildcard is a rule of the install, not a setting of this connector,
    so it is left out.
    """
    rows = (
        (
            await session.execute(
                select(TenantPolicy).where(_visible(TenantPolicy.tenant_id, tenant_id))
            )
        )
        .scalars()
        .all()
    )
    found: list[ClassificationEntry] = []
    for row in rows:
        if not isinstance(row.document, Mapping):
            continue
        scope: Scope = "install" if row.tenant_id is None else "tenant"
        for entry in entries_from_document(row.document, scope=scope):
            patterns = [p for p in (entry.connector, entry.group, entry.op) if p is not None]
            if entry.connector != connector_id or any(has_wildcard(p) for p in patterns):
                continue
            if entry.group is not None or entry.op is not None:
                found.append(entry)
    return found


def _matching(
    entries: Sequence[ClassificationEntry], coords: OpCoordinates, *, level: str
) -> list[tuple[str | None, Mapping[str, object] | None]]:
    """Category and labels of the *level* entries that match *coords*, least specific first.

    The match is the policy matcher's (:meth:`ClassificationEntry.matches`,
    every field the entry gives, the group too), and the order is its rank,
    so in :func:`_merge` the most specific entry wins.
    """
    matched = [e for e in entries if e.level == level and e.matches(coords)]
    return [(e.category, e.labels) for e in sorted(matched, key=lambda e: e.rank)]


def _stricter_level(code_level: str, overrides: Sequence[OperationPolicyOverride]) -> str | None:
    """The highest override level above the code's level, or ``None``."""
    rank = RISK_LEVELS.index
    levels = [o.safety_level for o in overrides if o.safety_level in RISK_LEVELS]
    best = max(levels, key=rank, default=None)
    if best is None or code_level not in RISK_LEVELS or rank(best) <= rank(code_level):
        return None
    return best


def _operation(
    row: EndpointDescriptor,
    group_key: str | None,
    overrides: Sequence[OperationPolicyOverride],
    doc_entries: Sequence[tuple[str | None, Mapping[str, object] | None]],
    *,
    with_agent_instructions: bool,
) -> dict[str, Any]:
    install = [o for o in overrides if o.tenant_id is None]
    tenant = [o for o in overrides if o.tenant_id is not None]
    classified = _merge([*doc_entries, *((o.category, o.labels) for o in [*install, *tenant])])
    approval_on = not row.requires_approval and any(o.requires_approval is True for o in overrides)
    instructions = {"llm_instructions": row.llm_instructions} if with_agent_instructions else {}
    return {
        "method": row.method,
        "path": row.path,
        "parameter_schema_sha256": _schema_sha256(row.parameter_schema),
        "group": group_key,
        "is_enabled": row.is_enabled,
        "custom_description": row.custom_description,
        **instructions,
        "category": classified.category,
        "labels": classified.labels,
        "risk_level": _stricter_level(row.safety_level, overrides),
        "always_needs_approval": approval_on,
        "deletes_at_import": row.deletes_at_import,
        "attributes": stored_answers(row),
    }


async def _imported_rows(session: AsyncSession, scope: ConnectorScope) -> list[EndpointDescriptor]:
    stmt = select(EndpointDescriptor).where(
        *_scope_clauses(EndpointDescriptor, scope),
        EndpointDescriptor.source_kind == "ingested",
    )
    return list((await session.execute(stmt)).scalars().all())


async def _overrides(
    session: AsyncSession, scope: ConnectorScope, tenant_id: UUID | None
) -> dict[str, list[OperationPolicyOverride]]:
    stmt = select(OperationPolicyOverride).where(
        OperationPolicyOverride.product == scope.product,
        OperationPolicyOverride.version == scope.version,
        OperationPolicyOverride.impl_id == scope.impl_id,
        _visible(OperationPolicyOverride.tenant_id, tenant_id),
    )
    found: dict[str, list[OperationPolicyOverride]] = {}
    for row in (await session.execute(stmt)).scalars():
        found.setdefault(row.op_id, []).append(row)
    return found


async def _login_ids(session: AsyncSession, tenants: set[UUID], scope: ConnectorScope) -> set[str]:
    """The login ids MEHO holds for the people of *tenants* and on the install rows of *scope*.

    An install row (no tenant) of the connector of *scope*, for example the
    import record of a built-in import, holds the login id of the person
    who made it.
    """
    found: set[str] = set()
    for model, column in _LOGIN_ID_COLUMNS:
        rows = model.tenant_id.in_(tenants)
        if model in _CONNECTOR_TABLES:
            install_rows = and_(
                model.product == scope.product,
                model.version == scope.version,
                model.impl_id == scope.impl_id,
                model.tenant_id.is_(None),
            )
            rows = or_(rows, install_rows)
        stmt = select(column).where(rows, column.is_not(None)).distinct()
        found.update((await session.execute(stmt)).scalars())
    return {value for value in found if not value.startswith(_PACKAGE_ID_PREFIX)}


def _fold(text: str) -> str:
    """*text* in the one folded form every check also compares: Unicode NFKC, then case folding.

    A letter written with a separate accent mark and the same letter
    written as one sign become the same, a compatibility letter such as the
    wide letter K (U+FF2B) becomes ``k``, and upper and lower case become one
    (``STRASSE`` and ``straße`` both become ``strasse``). Every check
    compares a text both as it is written to the file and in this form, and
    it folds the names and values it looks for with this same function.
    """
    return unicodedata.normalize("NFKC", text).casefold()


def _both_forms(text: str) -> tuple[str, ...]:
    """*text* as written, and its folded form when that differs."""
    folded = _fold(text)
    return (text,) if folded == text else (text, folded)


def _name_form(name: str) -> str:
    """*name* in the letters-and-digits form of the secret field rule, folded."""
    return "".join(c for c in _fold(name) if c.isalnum())


def _is_secret_field(key: str, names: set[str], forms: set[str]) -> bool:
    """True when *key* is one of the secret field *names*.

    A key counts when it is a name as stored, in either of its two forms
    (as written and folded, :func:`_both_forms`; *names* holds both forms of
    every name), or when its letters-and-digits form is not empty and is the
    form of a name (*forms*). A name with no letter or digit, such as ``_``,
    counts by its spelling only.
    """
    form = _name_form(key)
    return any(written in names for written in _both_forms(key)) or (bool(form) and form in forms)


async def _secret_field_names(session: AsyncSession, scope: ConnectorScope) -> set[str]:
    """The secret field names the connector of *scope* stores, exactly as stored.

    They come from the login setup of the connector (its scope row and the
    install row of the same product, version and implementation) and from
    every audit row of a login setup of that connector, which also names
    the secret fields of a login setup it replaced.
    """
    names: set[str] = set()
    stmt = select(IngestedAuthProfile.secret_fields).where(
        IngestedAuthProfile.product == scope.product,
        IngestedAuthProfile.version == scope.version,
        IngestedAuthProfile.impl_id == scope.impl_id,
        or_(
            IngestedAuthProfile.tenant_id.is_(None),
            IngestedAuthProfile.tenant_id == scope.tenant_id,
        ),
    )
    for fields in (await session.execute(stmt)).scalars():
        names.update(f for f in fields or [] if isinstance(f, str))
    tenant_scope = str(scope.tenant_id) if scope.tenant_id is not None else None
    stamps = select(AuditLog.payload).where(AuditLog.path == _PROFILE_STAMP_PATH)
    for payload in (await session.execute(stamps)).scalars():
        if not isinstance(payload, Mapping):
            continue
        same = (payload.get("product"), payload.get("version"), payload.get("impl_id")) == (
            scope.product,
            scope.version,
            scope.impl_id,
        )
        if not same or payload.get("tenant_scope") not in (tenant_scope, None):
            continue
        for key in _STAMP_SECRET_FIELDS:
            listed = payload.get(key)
            if isinstance(listed, list):
                names.update(f for f in listed if isinstance(f, str))
    return names


async def _install_values(
    session: AsyncSession,
    *,
    api_file_addresses: Iterable[str],
    tenant_ids: Iterable[UUID | None],
    reading_sub: str | None,
    scope: ConnectorScope,
) -> list[tuple[str, str]]:
    """``(value, kind)`` of each value of the install the file must not carry."""
    values = [(uri, "an API file address") for uri in api_file_addresses]
    tenants = {t for t in tenant_ids if t is not None}
    values += [(str(t), "the tenant id") for t in tenants]
    logins = {reading_sub} if reading_sub else set()
    logins |= await _login_ids(session, tenants, scope)
    if tenants:
        stmt = select(Target.id, Target.name, Target.aliases, Target.secret_ref).where(
            Target.tenant_id.in_(tenants)
        )
        for target_id, name, aliases, secret_ref in (await session.execute(stmt)).all():
            values.append((str(target_id), "the id of a target"))
            values += [(n, _KIND_TARGET_NAME) for n in [name, *(aliases or [])]]
            values.append((secret_ref, "the secret path of a target"))
    values += [(login, "the login id of a person") for login in sorted(logins)]
    return [(value, kind) for value, kind in values if isinstance(value, str) and value.strip()]


def _texts(value: object) -> Iterable[str]:
    """Each text inside *value*, keys of maps too."""
    if isinstance(value, str):
        yield value
    elif isinstance(value, Mapping):
        for key, inner in value.items():
            yield str(key)
            yield from _texts(inner)
    elif isinstance(value, list | tuple):
        for inner in value:
            yield from _texts(inner)


def _key_paths(value: object, path: tuple[Any, ...] = ()) -> Iterable[tuple[tuple[Any, ...], str]]:
    """Each key of a map inside *value* at any depth, with the path of the map that holds it."""
    if isinstance(value, Mapping):
        for key, inner in value.items():
            yield path, str(key)
            yield from _key_paths(inner, (*path, key))
    elif isinstance(value, list | tuple):
        for index, inner in enumerate(value):
            yield from _key_paths(inner, (*path, index))


def _key_place(path: tuple[Any, ...]) -> tuple[str, str | None]:
    """The place of the file and the free text of a key whose map sits at *path*.

    A group or an operation is named by its number. The field is the free
    text of a group or an operation that holds the key, which a person can
    correct. It is ``None`` for every other key: a field name of the format,
    which no person can correct.
    """
    if not path:
        return "the file", None
    section = str(path[0])
    if section in ("groups", "operations") and len(path) >= 2 and isinstance(path[1], int):
        label = "group" if section == "groups" else "operation"
        texts = _GROUP_TEXT_FIELDS if section == "groups" else _OPERATION_TEXT_FIELDS
        field = str(path[2]) if len(path) >= 3 and path[2] in texts else None
        return f"{label} {path[1] + 1} of the file", field
    return f"the {section} part of the file", None


def _check_no_secret_field_keys(content: Mapping[str, Any], names: set[str]) -> None:
    """Raise :class:`InstallValueInTextError` for the first key named as a secret field.

    One walk over every key of the file at every depth: the keys inside a
    text such as the agent instructions, and the format's own field names
    of the groups, the operations and the other parts of the file.
    """
    spellings = {written for name in names for written in _both_forms(name)}
    forms = {form for form in (_name_form(n) for n in names) if form}
    for path, key in _key_paths(content):
        if _is_secret_field(key, spellings, forms):
            where, field = _key_place(path)
            raise InstallValueInTextError(where=where, field=field, kind=KIND_SECRET_FIELD)


def _allowed_values(facts: type) -> dict[str, tuple[object, ...]]:
    """For each field of the dataclass *facts*, the values its type allows.

    The values come from the type of the field: each value of a
    ``Literal``, ``True`` and ``False`` for ``bool``, and ``None`` for an
    optional field.
    """
    hints = get_type_hints(facts)
    allowed: dict[str, tuple[object, ...]] = {}
    for field in dataclasses.fields(facts):
        values: list[object] = []
        pending = [hints[field.name]]
        while pending:
            hint = pending.pop()
            origin = get_origin(hint)
            if origin is Literal:
                values.extend(get_args(hint))
            elif origin in (Union, types.UnionType):
                pending.extend(get_args(hint))
            elif hint is bool:
                values.extend((True, False))
            elif hint is type(None):
                values.append(None)
        allowed[field.name] = tuple(values)
    return allowed


#: The values the format defines for the attributes of an operation, from the
#: class that defines the nine attributes.
_ATTRIBUTE_VALUES: Final[dict[str, tuple[object, ...]]] = _allowed_values(OperationFacts)


def _is_allowed(value: object, allowed: tuple[object, ...]) -> bool:
    return any(type(value) is type(a) and value == a for a in allowed)


def _without_format_values(field: str, value: object) -> object:
    """*value* of *field* without the attributes whose value the format defines.

    An attribute such as ``"credential": "write"`` is a value of the format,
    not a credential. An attribute with any other value stays and is checked
    like any text.
    """
    if field != "attributes" or not isinstance(value, Mapping):
        return value
    return {
        key: inner
        for key, inner in value.items()
        if not (key in _ATTRIBUTE_VALUES and _is_allowed(inner, _ATTRIBUTE_VALUES[key]))
    }


#: The free texts of a group and of an operation: all four kinds of value are checked.
_GROUP_TEXT_FIELDS: Final[tuple[str, ...]] = ("name", "when_to_use", "category", "labels")
_OPERATION_TEXT_FIELDS: Final[tuple[str, ...]] = (
    "custom_description",
    "llm_instructions",
    "category",
    "labels",
)
#: The key of a group and the path of an operation: checked first in their place.
_NAME_FIELDS: Final[tuple[str, ...]] = ("key", "path")

#: A value to look for: its pattern, what it is, and what joins it to a longer word
#: (``None``: it counts as plain text, whatever stands next to it).
_Patterns = Sequence[tuple[re.Pattern[str], str, frozenset[str] | None]]


def _joins(char: str, joiners: frozenset[str]) -> bool:
    """True when *char* next to a value joins it to a longer word.

    A letter or a digit of any script does, and so does an accent mark
    (Unicode category M), which belongs to the letter before it. So does a
    sign in *joiners*.
    """
    return char.isalnum() or unicodedata.category(char).startswith("M") or char in joiners


def _holds(text: str, pattern: re.Pattern[str], joiners: frozenset[str] | None) -> bool:
    """True when *text* holds *pattern*, as a whole word unless *joiners* is ``None``."""
    position = 0
    while (match := pattern.search(text, position)) is not None:
        if joiners is None:
            return True
        start, end = match.start(), match.end()
        before = start
        while before > 0 and unicodedata.category(text[before - 1]).startswith("M"):
            before -= 1  # an accent mark belongs to the sign before it
        joined_before = before > 0 and _joins(text[before - 1], joiners)
        joined_after = end < len(text) and _joins(text[end], joiners)
        if not joined_before and not joined_after:
            return True
        position = start + 1  # also the matches that overlap this one
    return False


def _found_kind(text: str, patterns: _Patterns) -> str | None:
    """What *text* holds that a setup file must not carry, or ``None``.

    Each value is looked for in the text as it is written to the file and
    in its folded form (:func:`_both_forms`); a hit in either counts.
    """
    forms = _both_forms(text)
    for pattern, kind, joiners in patterns:
        if any(_holds(written, pattern, joiners) for written in forms):
            return kind
    return KIND_CREDENTIAL if any(find_secret(w) is not None for w in forms) else None


def _field_kind(
    value: object,
    *,
    unique: _Patterns,
    names: _Patterns,
    free_text: bool,
) -> str | None:
    """What the field *value* holds that a setup file must not carry, or ``None``.

    Every field: the unique values of the install inside any text or key, a
    credential in any text, and MEHO's rule for secret-named fields on the
    whole value (so ``{"password": "..."}`` counts although neither its key
    nor its value does alone). A free text also: the names of targets as
    whole words. The rule for secret-named fields runs on the value as
    written and folded (:func:`_folded`).
    """
    patterns = [*unique, *names] if free_text else list(unique)
    for found in _texts(value):
        kind = _found_kind(found, patterns)
        if kind is not None:
            return kind
    for form in (value, _folded(value)):
        if scrub_secret_fields(form, hide_numbers=True) != form:
            return KIND_CREDENTIAL
    return None


def _folded(value: object) -> object:
    """*value* with every text and every key of a map in its folded form (:func:`_fold`)."""
    if isinstance(value, str):
        return _fold(value)
    if isinstance(value, Mapping):
        return {_fold(str(key)): _folded(inner) for key, inner in value.items()}
    if isinstance(value, list | tuple):
        return [_folded(inner) for inner in value]
    return value


def _places(content: Mapping[str, Any]) -> Iterable[tuple[str, Mapping[str, Any], tuple[str, ...]]]:
    """Each place of the file (its number, never its path or key), its fields and free texts."""
    for number, group in enumerate(content["groups"], start=1):
        yield f"group {number} of the file", group, _GROUP_TEXT_FIELDS
    for number, operation in enumerate(content["operations"], start=1):
        yield f"operation {number} of the file", operation, _OPERATION_TEXT_FIELDS
    for section in sorted(set(content) - {"groups", "operations"}):
        yield f"the {section} part of the file", {section: content[section]}, ()


def _is_uuid(value: str) -> bool:
    try:
        UUID(value)
    except ValueError:
        return False
    return True


def _value_pattern(value: str) -> re.Pattern[str]:
    """The pattern of *value* in both of its forms (:func:`_both_forms`).

    It is searched in both forms of a text, so the folded value in the
    folded text finds the value in any case. A hit is checked for word
    borders in the text it was found in, never in another form of it.
    """
    return re.compile("|".join(re.escape(w) for w in _both_forms(value)))


def _unique_joiners(value: str) -> frozenset[str] | None:
    """Plain text (``None``) for a long value or a UUID; else a whole word."""
    return None if _is_uuid(value) or len(value) >= _LONG_VALUE else _SHORT_JOINERS


def _check_no_install_values(
    content: Mapping[str, Any], values: Sequence[tuple[str, str]], secret_fields: set[str]
) -> None:
    """Raise :class:`InstallValueInTextError` for the first field that holds what it must not.

    One rule per kind of value (see the module text). The keys of the whole
    file are checked first, in one walk (:func:`_check_no_secret_field_keys`).
    *secret_fields* are the secret field names exactly as stored. A target name counts
    only as a whole word and only in a free text: a path segment or a key
    such as ``vcenter`` comes from the API file and is often also the name
    of a target. Every other value of the install counts inside any string,
    as :func:`_unique_joiners` says. The refusal names the place by its number and the
    field, never a path, a key or a text of the file.
    """
    _check_no_secret_field_keys(content, set(secret_fields))
    unique = [
        (_value_pattern(value), kind, _unique_joiners(value))
        for value, kind in values
        if kind != _KIND_TARGET_NAME
    ]
    names = [
        (_value_pattern(value), kind, _NAME_JOINERS)
        for value, kind in values
        if kind == _KIND_TARGET_NAME
    ]
    for where, item, free_texts in _places(content):
        # The key of a group and the path of an operation first, then the other fields.
        for field in sorted(item, key=lambda name: (name not in _NAME_FIELDS, name)):
            kind = _field_kind(
                _without_format_values(field, item[field]),
                unique=unique,
                names=names,
                free_text=field in free_texts,
            )
            if kind is not None:
                raise InstallValueInTextError(where=where, field=field, kind=kind)


async def _auth_scheme(session: AsyncSession, scope: ConnectorScope) -> str | None:
    stmt = select(IngestedAuthProfile.auth_scheme).where(
        *_scope_clauses(IngestedAuthProfile, scope)
    )
    return (await session.execute(stmt)).scalars().first()


async def build_setup_file(
    session: AsyncSession,
    *,
    connector_id: str,
    scope: ConnectorScope,
    reading_tenant_id: UUID | None,
    reading_sub: str | None,
    with_agent_instructions: bool,
) -> dict[str, Any]:
    """The setup file of the imported operations of *scope*, as a sorted document.

    Only imported operations (``source_kind == "ingested"``) are in it, and
    only the groups of *scope* that hold one. The overrides and the policy
    entries are the install's and those of *reading_tenant_id*. An override
    counts only when it raises the level or turns approval on; one that
    turns approval off is a note without its reason. With
    *with_agent_instructions* ``False`` the agent instructions are left out
    and ``left_out`` says so. *reading_sub* is the login id of the reader,
    checked like the other login ids. Call :func:`begin_one_snapshot` on *session*
    first, so every read sees one state.

    Raises :class:`NoImportedOperationsError` when the scope has no
    imported operation, and :class:`InstallValueInTextError` when a free
    text holds a value of the install.
    """
    rows = await _imported_rows(session, scope)
    if not rows:
        raise NoImportedOperationsError(connector_id)
    group_ids = {row.group_id for row in rows if row.group_id is not None}
    groups = (
        (
            await session.execute(
                select(OperationGroup).where(
                    OperationGroup.id.in_(group_ids), *_scope_clauses(OperationGroup, scope)
                )
            )
        )
        .scalars()
        .all()
        if group_ids
        else []
    )
    group_keys = {g.id: g.group_key for g in groups}
    entries = await _entries(session, reading_tenant_id, connector_id)
    overrides = await _overrides(session, scope, reading_tenant_id)
    operations = []
    for row in rows:
        key = group_keys.get(row.group_id) if row.group_id is not None else None
        coords = OpCoordinates(connector_id=connector_id, group_key=key, op_id=row.op_id)
        operations.append(
            _operation(
                row,
                key,
                overrides.get(row.op_id, []),
                _matching(entries, coords, level="op"),
                with_agent_instructions=with_agent_instructions,
            )
        )
    notes = [
        {"method": row.method, "path": row.path, "note": NOTE_APPROVAL_OFF}
        for row in rows
        if any(o.requires_approval is False for o in overrides.get(row.op_id, []))
    ]
    provenance = await load_spec_provenance(
        session,
        tenant_id=scope.tenant_id,
        product=scope.product,
        version=scope.version,
        impl_id=scope.impl_id,
    )
    content = {
        "format": SETUP_FILE_FORMAT,
        "format_version": SETUP_FILE_VERSION,
        "connector": {
            "connector_id": connector_id,
            "product": scope.product,
            "version": scope.version,
            "auth_scheme": await _auth_scheme(session, scope),
        },
        "api_files": [{"sha256": sha} for sha in sorted({p.sha256 for p in provenance})],
        "groups": _groups(groups, connector_id, entries),
        "operations": sorted(operations, key=lambda o: (o["path"] or "", o["method"] or "")),
        "notes": sorted(notes, key=lambda n: (n["path"] or "", n["method"] or "")),
        "left_out": [] if with_agent_instructions else [LEFT_OUT_AGENT_INSTRUCTIONS],
    }
    values = await _install_values(
        session,
        api_file_addresses=[p.uri for p in provenance],
        tenant_ids=[scope.tenant_id, reading_tenant_id],
        reading_sub=reading_sub,
        scope=scope,
    )
    _check_no_install_values(content, values, await _secret_field_names(session, scope))
    return content


def _groups(
    groups: Sequence[OperationGroup],
    connector_id: str,
    entries: Sequence[ClassificationEntry],
) -> list[dict[str, Any]]:
    """The groups of the file, sorted by key."""
    rendered = [
        {
            "key": g.group_key,
            "name": g.name,
            "when_to_use": g.when_to_use,
            **_classified_fields(
                _merge(
                    _matching(
                        entries,
                        OpCoordinates(connector_id=connector_id, group_key=g.group_key, op_id=""),
                        level="group",
                    )
                )
            ),
            "confirmed": _confirmed(g),
        }
        for g in groups
    ]
    return sorted(rendered, key=lambda g: str(g["key"]))


def _classified_fields(classified: _Classified) -> dict[str, Any]:
    return {"category": classified.category, "labels": classified.labels}
