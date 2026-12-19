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
starts an alias, so it must be quoted. The front block is plain YAML: no
anchors, aliases, merge keys or repeated keys, and size and nesting are
capped.

Every check fails closed: a bad file raises :class:`GuideError` with the
file and the reason. Nothing is skipped quietly. A link (symlink) or a
special file where a folder or guide should be is refused too.

Connector packages from other repositories add their folders under
``connectors/`` too, and the start-up check of connector folders
(:mod:`meho_backplane.connector_packages`) allows only listed ones. So
:func:`discover_connector_guides` walks that one folder and finds the
guides of built-in connectors and of installed packages alike. Like that
check, it looks only at package folders (with an ``__init__.py``). It
never imports connector code.
"""

from __future__ import annotations

import os
import re
import stat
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
MAX_GUIDE_BYTES: Final[int] = 64 * 1024
MAX_FRONT_BYTES: Final[int] = 8 * 1024
_MAX_FRONT_DEPTH: Final[int] = 10
_MAX_FRONT_NODES: Final[int] = 500
_KEYS: Final[frozenset[str]] = frozenset({"id", "title", "when_to_use", "applies_to", "operations"})
_APPLIES_TO_KEYS: Final[frozenset[str]] = frozenset({"connector", "versions"})
_SLUG: Final[str] = r"[a-z0-9]+(?:-[a-z0-9]+)*"
_GUIDE_ID: Final[re.Pattern[str]] = re.compile(rf"{_SLUG}(?:\.{_SLUG})+")
_CONNECTOR: Final[re.Pattern[str]] = re.compile(r"[a-z][a-z0-9_-]*")
_OP_ID: Final[re.Pattern[str]] = re.compile(r"[a-z][a-z0-9_-]*(?:\.[a-z0-9_-]+)+")
_CODE_SPAN: Final[re.Pattern[str]] = re.compile(r"`([^`\n]+)`")
_FRONT: Final[re.Pattern[str]] = re.compile(r"\A---\n(.*?)\n---\n(.*)\Z", re.DOTALL)


class GuideError(ValueError):
    """A guide file breaks the guide contract."""

    def __init__(self, source: str, reason: str) -> None:
        super().__init__(f"{source}: {reason}")
        self.source = source
        self.reason = reason


class _FrontError(Exception):
    """The front block uses YAML that guides do not allow."""


class _FrontLoader(yaml.SafeLoader):  # type: ignore[misc]  # yaml has no stubs here
    """A safe YAML loader with no anchors, aliases, merge keys or repeated
    keys, and a cap on nesting and on the number of values."""

    def __init__(self, stream: str) -> None:
        super().__init__(stream)
        self._depth = 0
        self._nodes = 0

    def compose_node(self, parent: Any, index: Any) -> Any:
        event = self.peek_event()
        if isinstance(event, yaml.AliasEvent) or getattr(event, "anchor", None) is not None:
            raise _FrontError("uses a YAML anchor or alias")
        self._nodes += 1
        if self._nodes > _MAX_FRONT_NODES:
            raise _FrontError(f"has more than {_MAX_FRONT_NODES} values")
        self._depth += 1
        if self._depth > _MAX_FRONT_DEPTH:
            raise _FrontError(f"nests deeper than {_MAX_FRONT_DEPTH} levels")
        try:
            return super().compose_node(parent, index)
        finally:
            self._depth -= 1

    def construct_mapping(self, node: Any, deep: bool = False) -> Any:
        keys: set[str] = set()
        for key_node, _ in node.value:
            if key_node.tag == "tag:yaml.org,2002:merge":
                raise _FrontError("uses a YAML merge key")
            if isinstance(key_node, yaml.ScalarNode):
                if key_node.value in keys:
                    raise _FrontError(f"repeats the key {key_node.value!r}")
                keys.add(key_node.value)
        return super().construct_mapping(node, deep)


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
    if len(text.encode("utf-8", "surrogatepass")) > MAX_GUIDE_BYTES:
        raise GuideError(source, f"is larger than {MAX_GUIDE_BYTES} bytes")
    secret = find_secret(text)
    if secret is not None:
        raise GuideError(source, f"holds what looks like a secret ({secret})")
    match = _FRONT.match(text.replace("\r\n", "\n"))
    if match is None:
        raise GuideError(source, "must start with a front block between two '---' lines")
    if len(match.group(1).encode("utf-8", "surrogatepass")) > MAX_FRONT_BYTES:
        raise GuideError(source, f"front block is larger than {MAX_FRONT_BYTES} bytes")
    loader = _FrontLoader(match.group(1))
    try:
        front = loader.get_single_data()
    except _FrontError as exc:
        raise GuideError(source, f"front block {exc}") from None
    except (
        yaml.YAMLError,
        RecursionError,
        ValueError,
        TypeError,
        AttributeError,
        KeyError,
        IndexError,
        OverflowError,
    ) as exc:
        # Past its own errors the safe loader raises ValueError for a date
        # that does not exist, AttributeError for a bad ``!!timestamp``,
        # KeyError for a bad ``!!bool``, IndexError for an empty ``!!int``
        # and OverflowError for a huge sexagesimal ``!!float``.
        raise GuideError(source, f"front block is not valid YAML ({type(exc).__name__})") from None
    finally:
        loader.dispose()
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

    A missing folder holds no guides. A bad file, a link or anything else
    that is not a real folder or file, or two guides with the same ID
    anywhere in *dirs*, raises :class:`GuideError`.
    """
    guides: list[Guide] = []
    seen: dict[str, str] = {}
    for folder in dirs:
        mode = _lstat_mode(folder)
        if mode is None:
            continue
        if stat.S_ISLNK(mode):
            raise GuideError(str(folder), "is a link; a guides folder must be a real folder")
        if not stat.S_ISDIR(mode):
            raise GuideError(str(folder), "is not a folder")
        for path in _list_folder(folder):
            if path.suffix != ".md":
                continue
            guide = parse_guide(_read_guide(path), str(path))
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
    folders: list[Path] = []
    for path in _list_folder(root):
        mode = _lstat_mode(path)
        if mode is None:
            continue
        if stat.S_ISLNK(mode):
            raise GuideError(str(path), "is a link; connector folders must be real folders")
        if not stat.S_ISDIR(mode):
            continue
        init_mode = _lstat_mode(path / "__init__.py")
        if init_mode is not None and stat.S_ISREG(init_mode):
            folders.append(path / "guides")
    return load_guides_from_dirs(folders)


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
    installed = set(installed_connectors)
    kept: list[Guide] = []
    for guide in guides:
        by_connector: dict[str, list[AppliesTo]] = {}
        for entry in guide.applies_to:
            by_connector.setdefault(entry.connector, []).append(entry)
        if by_connector and all(
            name in installed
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
    registered = set(registered_op_ids)
    errors: list[GuideOpError] = []
    for guide in guides:
        for op_id in guide.operations:
            if op_id not in registered:
                errors.append(GuideOpError(guide.id, guide.source, op_id, "operations"))
        prefixes = {e.connector for e in guide.applies_to}
        prefixes |= {op.split(".", 1)[0] for op in guide.operations}
        reported: set[str] = set()
        for span in _CODE_SPAN.findall(guide.body):
            span = span.strip()
            if (
                _OP_ID.fullmatch(span)
                and span.split(".", 1)[0] in prefixes
                and span not in registered
                and span not in reported
            ):
                reported.add(span)
                errors.append(GuideOpError(guide.id, guide.source, span, "body"))
    return errors


def _lstat_mode(path: Path) -> int | None:
    """Return the file mode of *path* without following a link.

    ``None`` means nothing is there. Any other error (such as no right to
    look into the parent folder) raises :class:`GuideError`, because
    ``Path.exists()`` and friends would hide it and so skip guides quietly.
    """
    try:
        return os.lstat(path).st_mode
    except (FileNotFoundError, NotADirectoryError):
        return None
    except OSError as exc:
        raise GuideError(str(path), f"cannot be read ({type(exc).__name__})") from None


def _list_folder(folder: Path) -> list[Path]:
    """List *folder* in a stable order; an unreadable folder raises."""
    try:
        return sorted(folder.iterdir())
    except OSError as exc:
        raise GuideError(str(folder), f"cannot be read ({type(exc).__name__})") from None


def _read_guide(path: Path) -> str:
    """Read one guide file: a real file (not a link), at most the size cap."""
    mode = _lstat_mode(path)
    if mode is not None and stat.S_ISLNK(mode):
        raise GuideError(str(path), "is a link; a guide must be a real file")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(path, flags)
        with os.fdopen(fd, "rb") as handle:
            if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
                raise GuideError(str(path), "is not a regular file")
            data = handle.read(MAX_GUIDE_BYTES + 1)
    except OSError as exc:
        raise GuideError(str(path), f"cannot be read ({type(exc).__name__})") from None
    if len(data) > MAX_GUIDE_BYTES:
        raise GuideError(str(path), f"is larger than {MAX_GUIDE_BYTES} bytes")
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        raise GuideError(str(path), "cannot be read (UnicodeDecodeError)") from None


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
