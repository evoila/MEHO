# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Connector guides: version-scoped how-to pages that ship with a connector.

A guide is one Markdown file in ``connectors/<name>/guides/``. It starts
with a YAML front block between two ``---`` lines::

    ---
    id: vmware.host.safe-evacuate
    title: Move all VMs off a host before maintenance
    when_to_use: A host must go into maintenance mode.
    applies_to:
      - connector: vmware
        versions: ">=8.0,<10.0"
    operations:
      - vmware.host.list
    ---
    Body text in Markdown.

All five keys are required and no other key is allowed. ``versions`` is a
PEP 440 version range or ``"*"`` for any version. In YAML a bare ``*``
starts an alias, so it must be quoted.

Every check fails closed: a bad file raises :class:`GuideError` with the
file and the reason. Nothing is skipped quietly.

Connector packages from other repositories add their folders under
``connectors/`` too, and the start-up check of connector folders
(:mod:`meho_backplane.connector_packages`) allows only listed ones. So
:func:`discover_connector_guides` walks that one folder and finds the
guides of built-in connectors and of installed packages alike. It never
imports connector code.
"""

from __future__ import annotations

import re
from collections.abc import Collection, Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final

import yaml
from packaging.specifiers import InvalidSpecifier, SpecifierSet
from packaging.version import InvalidVersion, Version

from meho_backplane.kb.secret_check import find_secret

__all__ = [
    "AppliesTo",
    "Guide",
    "GuideError",
    "GuideOpError",
    "discover_connector_guides",
    "filter_guides_for_estate",
    "load_guides_from_dirs",
    "parse_guide",
    "validate_guide_operations",
]

ANY_VERSION: Final[str] = "*"
_KEYS: Final[frozenset[str]] = frozenset({"id", "title", "when_to_use", "applies_to", "operations"})
_APPLIES_TO_KEYS: Final[frozenset[str]] = frozenset({"connector", "versions"})
_SLUG: Final[str] = r"[a-z0-9]+(?:-[a-z0-9]+)*"
_GUIDE_ID: Final[re.Pattern[str]] = re.compile(rf"{_SLUG}(?:\.{_SLUG})+")
_CONNECTOR: Final[re.Pattern[str]] = re.compile(r"[a-z][a-z0-9_]*")
_OP_ID: Final[re.Pattern[str]] = re.compile(r"[a-z][a-z0-9_-]*(?:\.[a-z0-9_-]+)+")
_CODE_SPAN: Final[re.Pattern[str]] = re.compile(r"`([^`\n]+)`")
_FRONT: Final[re.Pattern[str]] = re.compile(r"\A---\n(.*?)\n---\n(.*)\Z", re.DOTALL)


class GuideError(ValueError):
    """A guide file breaks the guide contract."""

    def __init__(self, source: str, reason: str) -> None:
        super().__init__(f"{source}: {reason}")
        self.source = source
        self.reason = reason


@dataclass(frozen=True)
class AppliesTo:
    """One connector and the version range a guide is written for."""

    connector: str
    versions: str

    def matches(self, version: str | None) -> bool:
        """Return whether *version* fits; an unknown version fits only ``*``."""
        if self.versions == ANY_VERSION:
            return True
        if version is None:
            return False
        try:
            return Version(version) in SpecifierSet(self.versions)
        except InvalidVersion:
            return False


@dataclass(frozen=True)
class Guide:
    """One checked guide."""

    id: str
    title: str
    when_to_use: str
    applies_to: tuple[AppliesTo, ...]
    operations: tuple[str, ...]
    body: str
    source: str


@dataclass(frozen=True)
class GuideOpError:
    """An op ID a guide names that is not in the operation catalog."""

    guide_id: str
    source: str
    op_id: str
    where: str  # "operations" or "body"


def parse_guide(text: str, source: str) -> Guide:
    """Check *text* against the guide contract and return the guide.

    Raises :class:`GuideError` naming *source* on any problem.
    """
    secret = find_secret(text)
    if secret is not None:
        raise GuideError(source, f"holds what looks like a secret ({secret})")
    match = _FRONT.match(text.replace("\r\n", "\n"))
    if match is None:
        raise GuideError(source, "must start with a front block between two '---' lines")
    try:
        front = yaml.safe_load(match.group(1))
    except yaml.YAMLError as exc:
        raise GuideError(source, f"front block is not valid YAML ({type(exc).__name__})") from None
    if not isinstance(front, dict):
        raise GuideError(source, "front block must be a mapping")
    _check_keys(source, "front block", front, _KEYS)
    body = match.group(2).strip()
    if not body:
        raise GuideError(source, "body is empty")
    guide_id = _text(source, front, "id")
    if not _GUIDE_ID.fullmatch(guide_id):
        raise GuideError(source, f"id {guide_id!r} must be a dotted lowercase name")
    operations = _list(source, front, "operations")
    for op_id in operations:
        if not isinstance(op_id, str) or not _OP_ID.fullmatch(op_id):
            raise GuideError(source, f"operations entry {op_id!r} is not an op ID")
    if len(set(operations)) != len(operations):
        raise GuideError(source, "operations lists an op ID twice")
    return Guide(
        id=guide_id,
        title=_text(source, front, "title"),
        when_to_use=_text(source, front, "when_to_use"),
        applies_to=tuple(_applies_to(source, item) for item in _list(source, front, "applies_to")),
        operations=tuple(operations),
        body=body,
        source=source,
    )


def load_guides_from_dirs(dirs: Iterable[Path]) -> list[Guide]:
    """Load every ``*.md`` file in *dirs*, in a stable order.

    A missing folder holds no guides. A bad file, or two guides with the
    same ID anywhere in *dirs*, raises :class:`GuideError`.
    """
    guides: list[Guide] = []
    seen: dict[str, str] = {}
    for folder in dirs:
        if not folder.is_dir():
            continue
        for path in sorted(folder.glob("*.md")):
            try:
                text = path.read_text(encoding="utf-8")
            except (OSError, UnicodeDecodeError) as exc:
                raise GuideError(str(path), f"cannot be read ({type(exc).__name__})") from None
            guide = parse_guide(text, str(path))
            if guide.id in seen:
                raise GuideError(str(path), f"id {guide.id!r} is also used by {seen[guide.id]}")
            seen[guide.id] = str(path)
            guides.append(guide)
    return guides


def discover_connector_guides(connectors_root: Path | None = None) -> list[Guide]:
    """Load the guides of every folder under ``connectors/``.

    This covers built-in connectors and the folders that installed
    connector packages add (see the module docstring).
    """
    root = connectors_root or Path(__file__).parent
    return load_guides_from_dirs(sorted(p / "guides" for p in root.iterdir() if p.is_dir()))


def filter_guides_for_estate(
    guides: Iterable[Guide],
    installed_connectors: Collection[str],
    detected_versions: Mapping[str, Collection[str | None]],
) -> list[Guide]:
    """Keep the guides that fit the installed connectors and their versions.

    *detected_versions* maps a connector to the versions found on its
    targets; ``None`` stands for a target whose version is unknown. A guide
    fits when every connector it names is installed and, for each one, at
    least one detected version fits one of its ranges. An unknown version
    fits only ``*``; a connector with no targets is treated the same way.
    """
    kept: list[Guide] = []
    for guide in guides:
        by_connector: dict[str, list[AppliesTo]] = {}
        for entry in guide.applies_to:
            by_connector.setdefault(entry.connector, []).append(entry)
        if all(
            name in installed_connectors
            and any(
                entry.matches(version)
                for entry in entries
                for version in (detected_versions.get(name) or (None,))
            )
            for name, entries in by_connector.items()
        ):
            kept.append(guide)
    return kept


def validate_guide_operations(
    guides: Iterable[Guide], registered_op_ids: Collection[str]
) -> list[GuideOpError]:
    """Return every op ID a guide names that is not registered.

    It checks the ``operations`` list and the code spans in the body. A
    code span counts as an op ID when it has the op ID shape and starts
    with a connector or op prefix the guide already names, so a file name
    such as ``config.yaml`` is not taken for one.
    """
    errors: list[GuideOpError] = []
    for guide in guides:
        for op_id in guide.operations:
            if op_id not in registered_op_ids:
                errors.append(GuideOpError(guide.id, guide.source, op_id, "operations"))
        prefixes = {e.connector for e in guide.applies_to}
        prefixes |= {op.split(".", 1)[0] for op in guide.operations}
        reported: set[str] = set()
        for span in _CODE_SPAN.findall(guide.body):
            span = span.strip()
            if (
                _OP_ID.fullmatch(span)
                and span.split(".", 1)[0] in prefixes
                and span not in registered_op_ids
                and span not in reported
            ):
                reported.add(span)
                errors.append(GuideOpError(guide.id, guide.source, span, "body"))
    return errors


def _check_keys(source: str, what: str, data: dict[Any, Any], allowed: frozenset[str]) -> None:
    missing = sorted(allowed - data.keys())
    unknown = sorted(str(k) for k in data.keys() - allowed)
    if missing:
        raise GuideError(source, f"{what} is missing {', '.join(missing)}")
    if unknown:
        raise GuideError(source, f"{what} has unknown keys {', '.join(unknown)}")


def _text(source: str, data: dict[str, Any], key: str) -> str:
    value = data[key]
    if not isinstance(value, str) or not value.strip():
        raise GuideError(source, f"{key} must be non-empty text")
    return value.strip()


def _list(source: str, data: dict[str, Any], key: str) -> list[Any]:
    value = data[key]
    if not isinstance(value, list) or not value:
        raise GuideError(source, f"{key} must be a non-empty list")
    return value


def _applies_to(source: str, item: Any) -> AppliesTo:
    if not isinstance(item, dict):
        raise GuideError(source, "applies_to entries must be mappings")
    _check_keys(source, "applies_to entry", item, _APPLIES_TO_KEYS)
    connector, versions = item["connector"], item["versions"]
    if not isinstance(connector, str) or not _CONNECTOR.fullmatch(connector):
        raise GuideError(source, f"applies_to connector {connector!r} is not a connector name")
    if not isinstance(versions, str) or not versions.strip():
        raise GuideError(source, f"applies_to versions for {connector} must be text")
    versions = versions.strip()
    if versions != ANY_VERSION:
        try:
            spec = SpecifierSet(versions)
        except InvalidSpecifier:
            raise GuideError(source, f"versions {versions!r} is not a version range") from None
        if not len(spec):
            raise GuideError(source, f"versions {versions!r} is not a version range")
    return AppliesTo(connector=connector, versions=versions)
