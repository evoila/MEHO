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
  It refuses text over ``max_bytes``, nesting over ``max_depth`` (an alias
  adds the nesting of its block), more than ``max_aliases`` aliases, an
  alias to a block that holds it, and a document that holds more than
  ``max_nodes`` values once every alias is counted as its full copy. It
  raises :class:`YamlReadError` (or its kind :class:`YamlLimitError` for a
  limit), a ``yaml.YAMLError``, so the ``except yaml.YAMLError`` a caller
  has already catches it. A message names at most the line and column.
- :func:`read_zip_member_bounded` reads one member of a ZIP archive held in
  memory. It refuses an archive over ``max_archive_bytes`` or with more
  than ``max_entries`` entries, and a member over ``max_member_bytes`` or
  that unpacks to more than ``max_ratio`` times its packed size (a member
  of up to 64 KiB skips the ratio check). Only a plain file, stored or
  packed with deflate, is read; it unpacks here with a hard cap, and must
  match the size and checksum the archive states. It raises
  :class:`ZipReadError` for every failure, also for a broken archive or a
  missing member.

The Semgrep rule ``meho-connector-unbounded-parse``
(``.semgrep/rules/meho-bounded-parse.yaml``) flags a direct YAML or ZIP read
in connector code.
"""

from __future__ import annotations

import io
import stat
import struct
import zipfile
import zlib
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
    "YamlReadError",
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

#: The start of each entry in the ZIP entry list, and of each member.
_CENTRAL_MARK: Final[bytes] = b"PK\x01\x02"
_LOCAL_MARK: Final[bytes] = b"PK\x03\x04"
#: Of a member's own header: its mark, and the lengths of name and extra field.
_LOCAL_HEADER: Final[struct.Struct] = struct.Struct("<4s22xHH")
#: A member up to this size passes the ratio check: a small file of one
#: repeated byte packs far more than 100 times, and cannot hurt.
_RATIO_GRACE_BYTES: Final[int] = 64 * 1024


class YamlReadError(yaml.YAMLError):  # type: ignore[misc]  # yaml has no stubs here
    """:func:`safe_yaml_load` cannot read the text.

    The message says at most the line and column. It never quotes the
    text, so a secret in the text cannot reach a log or an answer.
    ``problem_mark`` holds the place as a ``yaml.Mark`` with no text, or
    ``None``, so code that reads the line of a PyYAML error keeps working.
    """

    def __init__(self, message: str, mark: Any = None) -> None:
        line, column = getattr(mark, "line", None), getattr(mark, "column", None)
        self.problem_mark = (
            yaml.Mark("<text>", 0, line, column, None, None)
            if isinstance(line, int) and isinstance(column, int)
            else None
        )
        super().__init__(f"{message}{_place(self.problem_mark)}")


class YamlLimitError(YamlReadError):
    """The YAML text is over one of the limits of :func:`safe_yaml_load`."""


class ZipReadError(ValueError):
    """MEHO could not read the ZIP member, or the archive is over a limit."""


class _BoundedLoader(yaml.SafeLoader):  # type: ignore[misc]  # yaml has no stubs here
    """A SafeLoader that counts depth, aliases and values while it composes.

    Every value adds one to ``_values``. An alias adds the count of the
    block it names, so ``_values`` is the size of the document with every
    alias written out. An alias also adds the nesting of its block to the
    nesting where it stands, and an alias to a block that is not finished
    yet (a block that holds itself) is refused. The pure-Python loader is
    used on purpose: the LibYAML loader composes in C, where these counts
    cannot be kept.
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
        # Size and nesting of each finished block that has an anchor.
        self._anchor_sizes: dict[int, tuple[int, int]] = {}
        # For each open block: the deepest nesting of its finished children.
        self._child_heights: list[int] = [0]

    def _add_values(self, count: int) -> None:
        self._values += count
        if self._values > self._max_nodes:
            raise YamlLimitError(
                f"the YAML document holds more than {self._max_nodes} values "
                "(aliases count as full copies)"
            )

    def _check_depth(self, depth: int) -> None:
        if depth > self._max_depth:
            raise YamlLimitError(f"the YAML document nests deeper than {self._max_depth} levels")

    def _finish(self, height: int) -> None:
        self._child_heights[-1] = max(self._child_heights[-1], height)

    def compose_node(self, parent: yaml.Node | None, index: Any) -> yaml.Node:
        event = self.peek_event()
        if isinstance(event, yaml.AliasEvent):
            self._aliases += 1
            if self._aliases > self._max_aliases:
                raise YamlLimitError(
                    f"the YAML document holds more than {self._max_aliases} aliases (`*`)"
                )
            node = super().compose_node(parent, index)
            if id(node) not in self._anchor_sizes:
                raise YamlLimitError("a YAML alias (`*`) names a block that holds the alias")
            size, height = self._anchor_sizes[id(node)]
            self._check_depth(self._depth + height)
            self._add_values(size)
            self._finish(height)
            return node
        self._depth += 1
        self._check_depth(self._depth)
        self._child_heights.append(0)
        before = self._values
        node = super().compose_node(parent, index)
        height = self._child_heights.pop() + 1
        self._depth -= 1
        self._add_values(1)
        self._finish(height)
        if getattr(event, "anchor", None) is not None:
            self._anchor_sizes[id(node)] = (self._values - before, height)
        return node

    def construct_object(self, node: Any, deep: bool = False) -> Any:
        # ``!!int abc`` makes ``int`` raise a ValueError that quotes ``abc``.
        try:
            return super().construct_object(node, deep=deep)
        except yaml.YAMLError:
            raise
        except Exception:
            raise YamlReadError(
                "a YAML value cannot be read as the type its tag names", node.start_mark
            ) from None


def _place(mark: yaml.Mark | None) -> str:
    """`` (line L, column C)`` of a YAML mark, or empty text when there is none."""
    return "" if mark is None else f" (line {mark.line + 1}, column {mark.column + 1})"


def safe_yaml_load(
    text: str | bytes,
    *,
    max_bytes: int = YAML_MAX_BYTES,
    max_nodes: int = YAML_MAX_NODES,
    max_aliases: int = YAML_MAX_ALIASES,
    max_depth: int = YAML_MAX_DEPTH,
    default: Any = None,
) -> Any:
    """Read one YAML document like ``yaml.safe_load``, within limits.

    Text with no document (empty, or only comments) reads as *default*,
    which is ``None`` as with ``yaml.safe_load``. Text with more than one
    document is refused, as with ``yaml.safe_load``.

    Raises:
        YamlLimitError: The text is over a limit. It is a :class:`YamlReadError`.
        YamlReadError: The text is not valid YAML. It is a ``yaml.YAMLError``,
            and its message quotes nothing from the text.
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
    loader: _BoundedLoader | None = None
    try:
        loader = _BoundedLoader(
            text, max_nodes=max_nodes, max_aliases=max_aliases, max_depth=max_depth
        )
        node = loader.get_single_node()
        return default if node is None else loader.construct_document(node)
    except YamlReadError:
        raise
    except Exception as exc:
        # A PyYAML error quotes the bad line, an alias name or a tag.
        mark = getattr(exc, "problem_mark", None) or getattr(exc, "context_mark", None)
        raise YamlReadError("the text is not valid YAML", mark) from None
    finally:
        if loader is not None:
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

    The member must be a plain file, stored or packed with deflate. The
    packed bytes are unpacked here with a hard cap on the output, so the
    sizes the archive states are never trusted: the unpacked data must end
    within the limits, have exactly the stated size, and match the stated
    checksum.

    Raises:
        ZipReadError: The archive is broken, encrypted or over a limit; it
            has no member, or more than one member, named *member*; or the
            member is a folder, a link, or uses another packing method.
        TypeError: *archive* is not ``bytes`` or *member* is not ``str``.
    """
    if not isinstance(archive, bytes | bytearray | memoryview):
        raise TypeError(f"a ZIP archive must be bytes, not {type(archive).__name__}")
    if not isinstance(member, str):
        raise TypeError(f"a ZIP member name must be str, not {type(member).__name__}")
    if len(archive) > max_archive_bytes:
        raise ZipReadError(f"the ZIP archive is larger than {max_archive_bytes} bytes")
    data = bytes(archive)
    # Each entry starts with this mark, so the count is at least the entry
    # count. Checked before zipfile reads the entry list, which costs
    # memory for each entry.
    if data.count(_CENTRAL_MARK) > max_entries:
        raise ZipReadError(f"the ZIP archive has more than {max_entries} entries")
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            info = _pick_member(zf, member, max_entries)
            packed = _packed_bytes(data, info)
        return _unpack(info, packed, max_member_bytes, max_ratio)
    except ZipReadError:
        raise
    except Exception:
        # zipfile, zlib and struct errors can quote a member name.
        raise ZipReadError("the ZIP archive is broken") from None


def _pick_member(zf: zipfile.ZipFile, member: str, max_entries: int) -> zipfile.ZipInfo:
    entries = zf.infolist()
    if len(entries) > max_entries:
        raise ZipReadError(f"the ZIP archive has more than {max_entries} entries")
    matches = [info for info in entries if info.filename == member]
    if not matches:
        raise ZipReadError("the ZIP archive has no member of that name")
    if len(matches) > 1:
        raise ZipReadError("the ZIP archive has more than one member of that name")
    info = matches[0]
    if not _is_safe_name(info.orig_filename):
        raise ZipReadError("the ZIP member name is not a plain relative path")
    if info.flag_bits & 0x1:
        raise ZipReadError("the ZIP member is encrypted")
    if info.is_dir() or not _is_plain_file(info):
        raise ZipReadError("the ZIP member is not a plain file")
    if info.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
        raise ZipReadError("the ZIP member is packed with a method other than stored or deflate")
    return info


def _is_safe_name(name: str) -> bool:
    """False for a name with a ``..`` part, a leading ``/``, a ``\\`` or a NUL."""
    if name.startswith("/") or "\\" in name or "\x00" in name:
        return False
    return ".." not in name.split("/")


def _is_plain_file(info: zipfile.ZipInfo) -> bool:
    """False for a member whose Unix mode says link, folder, device or the like.

    A mode with no type (``0o600``, as Python's ``zipfile`` writes it) is a file.
    """
    return stat.S_IFMT(info.external_attr >> 16) in (0, stat.S_IFREG)


def _packed_bytes(data: bytes, info: zipfile.ZipInfo) -> bytes:
    """The packed bytes of *info*, found through its own header in *data*."""
    start = info.header_offset
    header = data[start : start + _LOCAL_HEADER.size]
    if len(header) != _LOCAL_HEADER.size:
        raise ZipReadError("the ZIP archive is broken")
    signature, name_len, extra_len = _LOCAL_HEADER.unpack(header)
    if signature != _LOCAL_MARK:
        raise ZipReadError("the ZIP archive is broken")
    name_at = start + _LOCAL_HEADER.size
    name = data[name_at : name_at + name_len]
    if name.decode("utf-8" if info.flag_bits & 0x800 else "cp437") != info.orig_filename:
        raise ZipReadError("the ZIP archive is broken")
    begin = name_at + name_len + extra_len
    packed = data[begin : begin + info.compress_size]
    if len(packed) != info.compress_size:
        raise ZipReadError("the ZIP archive is broken")
    return packed


def _unpack(info: zipfile.ZipInfo, packed: bytes, max_member_bytes: int, max_ratio: int) -> bytes:
    """Unpack *packed*; never make more than one byte over the limits."""
    limit = min(max_member_bytes, max(_RATIO_GRACE_BYTES, len(packed) * max_ratio))
    if info.compress_type == zipfile.ZIP_STORED:
        out = packed
    else:
        unpacker = zlib.decompressobj(-zlib.MAX_WBITS)
        out = unpacker.decompress(packed, limit + 1)
        if len(out) <= limit and not unpacker.eof:
            raise ZipReadError("the ZIP archive is broken")
    if len(out) > max_member_bytes:
        raise ZipReadError(f"the ZIP member unpacks to more than {max_member_bytes} bytes")
    if len(out) > limit:
        raise ZipReadError(f"the ZIP member unpacks to more than {max_ratio} times its packed size")
    if len(out) != info.file_size or zlib.crc32(out) != info.CRC:
        raise ZipReadError("the ZIP member does not match the size or checksum the archive states")
    return out
