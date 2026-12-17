# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Read YAML text and ZIP archives from a caller or a vendor, with limits.

A small YAML text or ZIP archive can stand for a very large one:

- a YAML alias (``*name``) counts as a full copy of the block it names, so
  a few nested aliases in a 1 KB text stand for a billion values;
- deep nesting (``[[[[...``) makes the parser recurse until Python stops;
- a ZIP member can unpack to a thousand times its packed size.

Connectors read such input only through the two functions here. Each one
refuses input over its limits before it builds the result, and raises one
error type, so a caller fails closed with a plain message. The messages
never quote the input.

- :func:`safe_yaml_load` reads one YAML document like ``yaml.safe_load``.
  It refuses text over ``max_bytes``, nesting over ``max_depth``, more than
  ``max_aliases`` aliases, and a document that holds more than
  ``max_nodes`` values once every alias is counted as its full copy. It
  raises :class:`YamlLimitError`, a ``yaml.YAMLError``, so the
  ``except yaml.YAMLError`` a caller has already catches it.
- :func:`read_zip_member_bounded` reads one member of a ZIP archive held in
  memory. It refuses an archive over ``max_archive_bytes`` or with more
  than ``max_entries`` entries, and a member over ``max_member_bytes`` or
  that unpacks to more than ``max_ratio`` times its packed size (a member
  of up to 64 KiB skips the ratio check). It raises
  :class:`ZipReadError` for every failure, also for a broken archive or a
  missing member.

The Semgrep rule ``meho-connector-unbounded-parse``
(``.semgrep/rules/meho-bounded-parse.yaml``) flags a direct YAML or ZIP read
in connector code.
"""

from __future__ import annotations

import io
import zipfile
from typing import Any, Final

import yaml

__all__ = [
    "YAML_MAX_ALIASES",
    "YAML_MAX_BYTES",
    "YAML_MAX_DEPTH",
    "YAML_MAX_NODES",
    "ZIP_MAX_ARCHIVE_BYTES",
    "ZIP_MAX_ENTRIES",
    "ZIP_MAX_MEMBER_BYTES",
    "ZIP_MAX_RATIO",
    "YamlLimitError",
    "ZipReadError",
    "read_zip_member_bounded",
    "safe_yaml_load",
]

#: Largest YAML text, in bytes (as UTF-8).
YAML_MAX_BYTES: Final[int] = 1024 * 1024
#: Most values in one document, with every alias counted as its full copy.
YAML_MAX_NODES: Final[int] = 100_000
#: Most aliases (``*name``) in one document.
YAML_MAX_ALIASES: Final[int] = 100
#: Deepest nesting of lists and maps.
YAML_MAX_DEPTH: Final[int] = 64

#: Largest ZIP archive, in bytes.
ZIP_MAX_ARCHIVE_BYTES: Final[int] = 50 * 1024 * 1024
#: Most entries in one archive.
ZIP_MAX_ENTRIES: Final[int] = 1_000
#: Largest unpacked member, in bytes.
ZIP_MAX_MEMBER_BYTES: Final[int] = 10 * 1024 * 1024
#: Most times a member may unpack to its packed size.
ZIP_MAX_RATIO: Final[int] = 100

_CHUNK: Final[int] = 64 * 1024
#: A member up to this size passes the ratio check: a small file of one
#: repeated byte packs far more than 100 times, and cannot hurt.
_RATIO_GRACE_BYTES: Final[int] = 64 * 1024


class YamlLimitError(yaml.YAMLError):  # type: ignore[misc]  # yaml has no stubs here
    """The YAML text is over one of the limits of :func:`safe_yaml_load`."""


class ZipReadError(ValueError):
    """MEHO could not read the ZIP member, or the archive is over a limit."""


class _BoundedLoader(yaml.SafeLoader):  # type: ignore[misc]  # yaml has no stubs here
    """A SafeLoader that counts depth, aliases and values while it composes.

    Every value adds one to ``_values``. An alias adds the count of the
    block it names, so ``_values`` is the size of the document with every
    alias written out. The pure-Python loader is used on purpose: the
    LibYAML loader composes in C, where these counts cannot be kept.
    """

    def __init__(
        self, stream: str | bytes, *, max_nodes: int, max_aliases: int, max_depth: int
    ) -> None:
        super().__init__(stream)
        self._max_nodes = max_nodes
        self._max_aliases = max_aliases
        self._max_depth = max_depth
        self._depth = 0
        self._aliases = 0
        self._values = 0
        self._anchor_sizes: dict[int, int] = {}

    def _add_values(self, count: int) -> None:
        self._values += count
        if self._values > self._max_nodes:
            raise YamlLimitError(
                f"the YAML document holds more than {self._max_nodes} values "
                "(aliases count as full copies)"
            )

    def compose_node(self, parent: yaml.Node | None, index: Any) -> yaml.Node:
        event = self.peek_event()
        if isinstance(event, yaml.AliasEvent):
            self._aliases += 1
            if self._aliases > self._max_aliases:
                raise YamlLimitError(
                    f"the YAML document holds more than {self._max_aliases} aliases (`*`)"
                )
            node = super().compose_node(parent, index)
            self._add_values(self._anchor_sizes.get(id(node), 1))
            return node
        self._depth += 1
        if self._depth > self._max_depth:
            raise YamlLimitError(f"the YAML document nests deeper than {self._max_depth} levels")
        before = self._values
        node = super().compose_node(parent, index)
        self._depth -= 1
        self._add_values(1)
        if getattr(event, "anchor", None) is not None:
            self._anchor_sizes[id(node)] = self._values - before
        return node


def safe_yaml_load(
    text: str | bytes,
    *,
    max_bytes: int = YAML_MAX_BYTES,
    max_nodes: int = YAML_MAX_NODES,
    max_aliases: int = YAML_MAX_ALIASES,
    max_depth: int = YAML_MAX_DEPTH,
) -> Any:
    """Read one YAML document like ``yaml.safe_load``, within limits.

    Empty text reads as ``None``, as with ``yaml.safe_load``. Text with more
    than one document is refused, as with ``yaml.safe_load``.

    Raises:
        YamlLimitError: The text is over a limit. It is a ``yaml.YAMLError``.
        yaml.YAMLError: The text is not valid YAML.
        TypeError: *text* is not ``str`` or ``bytes``.
    """
    if not isinstance(text, str | bytes):
        raise TypeError(f"YAML text must be str or bytes, not {type(text).__name__}")
    # A str has at least as many UTF-8 bytes as characters: check the cheap
    # count first, so an oversize text is never encoded.
    if len(text) > max_bytes or (
        isinstance(text, str) and len(text.encode("utf-8", "surrogatepass")) > max_bytes
    ):
        raise YamlLimitError(f"the YAML text is larger than {max_bytes} bytes")
    loader = _BoundedLoader(text, max_nodes=max_nodes, max_aliases=max_aliases, max_depth=max_depth)
    try:
        return loader.get_single_data()
    finally:
        loader.dispose()


def read_zip_member_bounded(
    archive: bytes,
    member: str,
    *,
    max_archive_bytes: int = ZIP_MAX_ARCHIVE_BYTES,
    max_entries: int = ZIP_MAX_ENTRIES,
    max_member_bytes: int = ZIP_MAX_MEMBER_BYTES,
    max_ratio: int = ZIP_MAX_RATIO,
) -> bytes:
    """Return the unpacked bytes of the member named *member* of *archive*.

    The sizes in the archive are checked before any byte is unpacked, and
    again while it unpacks, so an archive whose sizes lie is refused too.

    Raises:
        ZipReadError: The archive is broken, encrypted or over a limit, or
            it has no member, or more than one member, named *member*.
        TypeError: *archive* is not ``bytes``.
    """
    if not isinstance(archive, bytes | bytearray | memoryview):
        raise TypeError(f"a ZIP archive must be bytes, not {type(archive).__name__}")
    if len(archive) > max_archive_bytes:
        raise ZipReadError(f"the ZIP archive is larger than {max_archive_bytes} bytes")
    try:
        with zipfile.ZipFile(io.BytesIO(archive)) as zf:
            info = _pick_member(zf, member, max_entries)
            _check_member_size(info.file_size, info.compress_size, max_member_bytes, max_ratio)
            out = bytearray()
            with zf.open(info) as stream:
                while chunk := stream.read(_CHUNK):
                    out += chunk
                    _check_member_size(len(out), info.compress_size, max_member_bytes, max_ratio)
            return bytes(out)
    except ZipReadError:
        raise
    except (zipfile.BadZipFile, zipfile.LargeZipFile) as exc:
        raise ZipReadError(f"the ZIP archive is broken: {exc}") from None
    except (NotImplementedError, RuntimeError, OSError, EOFError, ValueError) as exc:
        raise ZipReadError(f"the ZIP member cannot be read: {type(exc).__name__}") from None


def _pick_member(zf: zipfile.ZipFile, member: str, max_entries: int) -> zipfile.ZipInfo:
    entries = zf.infolist()
    if len(entries) > max_entries:
        raise ZipReadError(f"the ZIP archive has more than {max_entries} entries")
    matches = [info for info in entries if info.filename == member]
    if not matches:
        raise ZipReadError("the ZIP archive has no member of that name")
    if len(matches) > 1:
        raise ZipReadError("the ZIP archive has more than one member of that name")
    if matches[0].flag_bits & 0x1:
        raise ZipReadError("the ZIP member is encrypted")
    return matches[0]


def _check_member_size(size: int, packed: int, max_member_bytes: int, max_ratio: int) -> None:
    if size > max_member_bytes:
        raise ZipReadError(f"the ZIP member unpacks to more than {max_member_bytes} bytes")
    if size > _RATIO_GRACE_BYTES and size > max(packed, 1) * max_ratio:
        raise ZipReadError(f"the ZIP member unpacks to more than {max_ratio} times its packed size")
