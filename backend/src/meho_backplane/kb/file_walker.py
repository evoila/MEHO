# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Directory walker that turns a kb directory into ingest-ready records.

Given a root path, the walker yields :class:`KbFileRecord` instances
for every Markdown file under the root that is not hidden and not
matched by the optional ``.kb-ignore`` file. Each record carries the
extracted slug (filename stem, or the ``slug:`` front-matter
override when present), the body text (with the front-matter
stripped if any was present), and the front-matter metadata dict.

Filters
-------

* **Regular files inside the root only** -- a file is read only when
  it is a regular file and its real location (from
  :func:`os.path.realpath`) is inside the root. The walk does not
  follow links: it skips a linked file and does not enter a linked
  folder. It also skips special files such as pipes, sockets and
  devices. The same rule applies to ``.kb-ignore``. Each skipped file
  gets one ``kb_file_skipped`` warning log line with the reason.
* **Hidden files** -- any path with a component starting with ``.``
  is skipped. Catches editor swap files (``.foo.md.swp``),
  ``.git/`` checkouts, ``.DS_Store`` directories, and the
  ``.kb-ignore`` file itself. Implemented by walking ``Path.parts``
  rather than relying on POSIX ``hidden`` semantics, so a Windows
  operator's checkout produces the same skip set as a Linux operator's.
* **``.kb-ignore`` patterns** -- when the root contains a
  ``.kb-ignore`` file, its non-comment, non-blank lines are parsed
  as ``fnmatch`` glob patterns matched against the file's path
  relative to the kb root (forward-slash separators on every
  platform). Patterns matching a directory name (e.g.
  ``drafts/*``) match any file beneath that directory. The file
  format is intentionally tiny:

  * One pattern per line.
  * Lines starting with ``#`` are comments.
  * Blank lines are ignored.
  * Patterns are glob patterns evaluated via :func:`fnmatch.fnmatch`.

  Gitignore-style negation (``!``), anchoring (``/``), and ``**``
  recursion are deliberately out of scope -- the operator's expected
  use case is "skip drafts/ and todo.md", not "model a full VCS
  ignore policy". Operators with richer ignore needs should pre-
  filter their kb directory before pointing the walker at it.

Slug extraction
---------------

* Default: ``Path.stem`` of the filename (``vcenter-9.0-snapshot-revert.md``
  → ``vcenter-9.0-snapshot-revert``).
* Override: when the front-matter contains a non-empty string at the
  ``slug`` key, that string wins. The override is the future-compat
  hook for cases where the filesystem-name and operator-facing slug
  must diverge (renaming a slug without breaking the URL the way a
  filename rename would).
* Either way the resulting slug is validated against
  :data:`~meho_backplane.kb.schemas.SLUG_PATTERN`. A slug that fails
  validation surfaces as :class:`~meho_backplane.kb.schemas.InvalidKbSlugError`
  from :func:`walk_kb_directory`; the service-level wrapper catches
  the exception and counts the file as an error.

Front-matter parsing
--------------------

Front-matter is parsed via the ``python-frontmatter`` 1.x library:
``frontmatter.parse(text)`` returns the header dict and the body text
with the ``---`` delimiters stripped. Files without front-matter return
an empty dict and the original text; malformed YAML raises
``yaml.YAMLError`` which the walker re-raises as
:class:`KbFileParseError` so callers can distinguish parse failure
from disk-read failure. ``frontmatter.loads`` is not used: it passes
the header into the ``Post`` constructor, where a field named
``content`` or ``handler``, or a key that is not text, raises
``TypeError``. A key that is not text fails the file with
:class:`KbFileParseError` instead.

Header values are stored as the text the author wrote for dates and
decimal numbers. Plain YAML would turn ``learned_at: 2026-11-03`` into a
date object, which the JSON column cannot store, and ``version: 3.10``
into the number 3.1. The walker reads the header with a loader that keeps
both as text (``"2026-11-03"``, ``"3.10"``). That loader is used only
when the file starts with a YAML header (``---`` on the first line). A
JSON header and a file without a header are read as before: a ``---``
line later in a plain note is body text, not a header. A header value
that still cannot be written as JSON fails the file with one short error
that names the file and the field, in the dry run and in the real run
alike.

Out of scope (deferred)
-----------------------

* Non-Markdown formats (``.rst`` / ``.org`` / ``.html``) -- the
  consumer's kb is Markdown-only, and supporting more formats means
  picking a multi-format parser. v0.2.next.
* Watching for filesystem changes (auto-reingest) -- v0.2 is
  explicitly on-demand only per the parent Initiative.
"""

from __future__ import annotations

import fnmatch
import json
import os
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import frontmatter
import structlog
import yaml
from frontmatter.default_handlers import YAMLHandler

from meho_backplane.kb.schemas import validate_slug
from meho_backplane.lesson_header import normalise_lesson_header

__all__ = [
    "KB_IGNORE_FILENAME",
    "KbFileParseError",
    "KbFileRecord",
    "assert_header_storable",
    "parse_front_matter",
    "walk_kb_directory",
]


#: Operator-config filename consulted at the kb root. One file at the
#: root only; nested ``.kb-ignore`` files are not consulted (the
#: alternative -- per-directory cascading patterns -- expands the
#: operator's mental model without a clear v0.2 win).
KB_IGNORE_FILENAME: str = ".kb-ignore"


@dataclass(frozen=True)
class KbFileRecord:
    """One discovered Markdown file, ready to feed into ``index_document``.

    ``path`` is the absolute path to the source file (used to read
    it; never stored or returned); ``relative_path`` is the same file
    relative to the kb root with POSIX separators -- the value stored
    as provenance and used in error messages; ``slug`` is the
    operator-facing identifier the kb service uses as
    ``documents.source_id``; ``body`` is the file content with
    front-matter stripped; ``metadata`` is the front-matter dict
    (``{}`` when the file has no front-matter).

    Frozen so the walker's output cannot be silently mutated by a
    caller mid-loop. Lightweight enough to hold for an entire kb
    in memory (typical corpus: ~50 files, ~5 KB each → ~250 KB).
    """

    path: Path
    relative_path: str
    slug: str
    body: str
    metadata: dict[str, object]


#: Limits on a YAML header. A real header is a few short fields; these
#: refuse a header built to use up memory or the call stack.
_HEADER_MAX_BYTES = 64 * 1024
_HEADER_MAX_DEPTH = 32
_HEADER_MAX_NODES = 2000


class _HeaderYamlLoader(yaml.SafeLoader):  # type: ignore[misc]
    """Header loader that keeps dates and decimal numbers as the author's text.

    Stock PyYAML turns an unquoted date into a ``date``, a date with a
    time into a ``datetime`` and ``3.10`` into the float 3.1. A date
    cannot be written to the JSON column, and the float loses its last
    digit. Both constructors return the text of the node instead. The
    subclass copies the parent's constructor table before it changes it,
    so ``yaml.SafeLoader`` itself stays as it is.

    Anchors (``&name``) and aliases (``*name``) are refused before any
    node is built. An alias counts as a full copy of the block it names,
    so a few nested aliases in a small header stand for a very large
    value (an alias bomb). A header must write each value out.

    A header nested deeper than :data:`_HEADER_MAX_DEPTH` or with more
    than :data:`_HEADER_MAX_NODES` values is refused too: PyYAML builds
    nested values by recursion, so a short line of ``[`` would otherwise
    end in a ``RecursionError``.
    """

    def __init__(self, stream: str) -> None:
        super().__init__(stream)
        self._header_depth = 0
        self._header_nodes = 0

    def compose_node(self, parent: yaml.Node | None, index: Any) -> yaml.Node:
        event = self.peek_event()
        line = event.start_mark.line + 1
        if isinstance(event, yaml.AliasEvent) or getattr(event, "anchor", None) is not None:
            raise yaml.YAMLError(
                f"anchors (`&`) and aliases (`*`) are not accepted (line {line}); "
                "write each value out"
            )
        self._header_nodes += 1
        if self._header_nodes > _HEADER_MAX_NODES:
            raise yaml.YAMLError(f"the header has more than {_HEADER_MAX_NODES} values")
        if self._header_depth >= _HEADER_MAX_DEPTH:
            raise yaml.YAMLError(
                f"the header is nested more than {_HEADER_MAX_DEPTH} levels deep (line {line})"
            )
        self._header_depth += 1
        try:
            return super().compose_node(parent, index)
        finally:
            self._header_depth -= 1


_HeaderYamlLoader.add_constructor("tag:yaml.org,2002:timestamp", lambda _loader, node: node.value)
_HeaderYamlLoader.add_constructor("tag:yaml.org,2002:float", lambda _loader, node: node.value)


class _HeaderYamlHandler(YAMLHandler):
    """``python-frontmatter`` handler that reads the header with :class:`_HeaderYamlLoader`."""

    def load(self, fm: str, **kwargs: object) -> Any:
        if len(fm.encode("utf-8")) > _HEADER_MAX_BYTES:
            raise yaml.YAMLError(f"the header is larger than {_HEADER_MAX_BYTES} bytes")
        kwargs.setdefault("Loader", _HeaderYamlLoader)
        return yaml.load(fm, **kwargs)


_HEADER_HANDLER = _HeaderYamlHandler()


class KbFileParseError(ValueError):
    """The file's front-matter could not be parsed as YAML.

    Subclass of :class:`ValueError` -- same parent as
    :class:`~meho_backplane.kb.schemas.InvalidKbSlugError` so a caller
    treating the failure as input-shape problem can use one ``except``
    clause. The original :class:`yaml.YAMLError` is chained via the
    standard ``raise ... from ...`` so the underlying YAML error
    detail (line number, expected token) is preserved.
    """


def walk_kb_directory(
    root: Path,
    errors: list[str] | None = None,
) -> Iterator[KbFileRecord]:
    """Yield one :class:`KbFileRecord` per ingestible Markdown file under *root*.

    Walks *root* recursively, skipping hidden paths and any path
    matched by the optional :data:`KB_IGNORE_FILENAME` patterns at
    the root. Only regular files inside *root* are read; links and
    special files are skipped (see the module docstring). Each yielded
    record carries the slug (validated) plus the body and metadata
    extracted from the file's front-matter.

    Per-file error handling depends on whether *errors* is supplied:

    * ``errors is None`` (strict mode, default) -- the first
      per-file failure (read error, front-matter parse error, slug
      validation failure) propagates out of the generator and
      terminates iteration. Use this shape when a single bad file
      should abort the run.
    * ``errors`` is a list (best-effort mode) -- per-file failures
      are caught, formatted as ``"<relative path>: <reason>"``, and appended
      to the supplied list; the walker continues with the next
      file. Use this shape from :meth:`KbService.ingest_directory`
      where a single bad file must not abort a 44-entry corpus.
      A Python generator is closed once an internal exception
      propagates -- recovering across files requires catching
      *inside* the loop rather than wrapping the consumer's
      ``next()`` call.

    Parameters
    ----------
    root
        Path to the kb directory. Must exist and be a directory;
        otherwise :class:`NotADirectoryError` / :class:`FileNotFoundError`
        is raised from the underlying :meth:`Path.is_dir` check. The
        path is resolved once at the top with :func:`os.path.realpath`,
        so *root* itself may be given through a link. Links found
        inside it are not followed.
    errors
        Optional list to which per-file error strings are appended
        (best-effort mode). When ``None`` (strict mode) per-file
        failures propagate.

    Yields
    ------
    KbFileRecord
        One per discovered ingestible file, sorted by POSIX relative
        path. :func:`os.walk` returns files in whatever order the
        filesystem lists them, so the walker sorts before yielding --
        the same tree always yields the same sequence.
    """
    log = structlog.get_logger()
    root = Path(os.path.realpath(root))
    if not root.is_dir():
        raise NotADirectoryError(f"kb root is not a directory: {root}")
    # The separator at the end makes the prefix check match whole folder
    # names only: "<root>-old/a.md" is not inside "<root>".
    root_prefix = os.path.join(root, "")

    ignore_patterns = _read_ignore_patterns(root, root_prefix)
    for rel, path in _list_markdown_files(root):
        if _is_hidden(path, root):
            continue
        if _is_ignored(rel, ignore_patterns):
            log.debug("kb_file_ignored", path=rel, patterns=ignore_patterns)
            continue
        reason = _skip_reason(path, root_prefix)
        if reason is not None:
            log.warning("kb_file_skipped", path=rel, reason=reason)
            continue
        try:
            yield _build_record(path, rel)
        except (UnicodeDecodeError, KbFileParseError, ValueError, OSError) as exc:
            # ValueError covers InvalidKbSlugError (subclass).
            # OSError covers PermissionError + other read-time
            # failures the rglob iterator may surface lazily on
            # individual entries (network mounts, race with a
            # concurrent rm). In strict mode (errors is None) we
            # re-raise so the caller sees the original exception
            # type; in best-effort mode we append a formatted entry
            # and continue.
            if errors is None:
                raise
            errors.append(f"{rel}: {exc}")


def _list_markdown_files(root: Path) -> list[tuple[str, Path]]:
    """Return ``(relative path, path)`` for each ``*.md`` name under *root*, sorted.

    :func:`os.walk` does not enter linked folders (``followlinks`` is
    off by default). Linked files and special files are still listed
    here; :func:`_skip_reason` drops them before anything is read.
    """
    found: list[tuple[str, Path]] = []
    for dirpath, _dirnames, filenames in os.walk(root):
        for name in filenames:
            if name.endswith(".md"):
                path = Path(dirpath, name)
                found.append((path.relative_to(root).as_posix(), path))
    return sorted(found)


def _skip_reason(path: Path, root_prefix: str) -> str | None:
    """Return why *path* must not be read, or ``None`` when it may be read.

    Only a regular file whose real location is inside the root is
    read. *root_prefix* is the real root path with a separator at the
    end. :func:`os.path.islink` looks at the entry itself, so a link
    is never followed here. If the entry turns into a link after that
    check, the real-location check still catches a link that points
    outside the root.
    """
    if os.path.islink(path):
        return "link"
    if not os.path.isfile(path):
        return "not a regular file"
    if not os.path.realpath(path).startswith(root_prefix):
        return "outside the root"
    return None


def _read_ignore_patterns(root: Path, root_prefix: str) -> tuple[str, ...]:
    """Read root's ``.kb-ignore`` file into a tuple of glob patterns.

    Returns an empty tuple when no file exists. A ``.kb-ignore`` that
    is not a regular file inside the root (for example a link) is not
    read either: it gets a ``kb_file_skipped`` log line and no
    patterns apply. Lines starting with
    ``#`` and blank lines are filtered out. Trailing whitespace on
    every pattern is stripped so a stray space at end of line does
    not produce a never-matching pattern. The file is read with
    UTF-8; any decode error surfaces as :class:`UnicodeDecodeError`
    to the caller -- a kb root with a non-UTF-8 ``.kb-ignore`` is
    operator misconfiguration we want to fail loudly on, not
    silently swallow.
    """
    ignore_file = root / KB_IGNORE_FILENAME
    if not os.path.lexists(ignore_file):
        return ()
    reason = _skip_reason(ignore_file, root_prefix)
    if reason is not None:
        structlog.get_logger().warning("kb_file_skipped", path=KB_IGNORE_FILENAME, reason=reason)
        return ()
    lines = ignore_file.read_text(encoding="utf-8").splitlines()
    patterns = tuple(
        stripped for line in lines if (stripped := line.strip()) and not stripped.startswith("#")
    )
    return patterns


def _is_hidden(path: Path, root: Path) -> bool:
    """Return True when any component of *path* relative to *root* starts with ``.``.

    Forward-slash separator works on every platform because
    :meth:`Path.relative_to` produces a :class:`PurePath` whose
    ``.parts`` are OS-agnostic. The root's own components are
    intentionally excluded from the check -- an operator with a kb
    living at ``/Users/.config/kb`` should be able to ingest it.
    """
    try:
        rel = path.relative_to(root)
    except ValueError:
        # ``relative_to`` raises when *path* is not under *root*. The
        # walk never produces a path outside root, but defensive
        # coding keeps this helper testable in isolation.
        return True
    return any(part.startswith(".") for part in rel.parts)


def _is_ignored(rel_path: str, patterns: tuple[str, ...]) -> bool:
    """Return True when *rel_path* matches any of *patterns* via :func:`fnmatch.fnmatch`.

    Patterns are matched against the full forward-slash relative path
    *and* against each path component independently, so a pattern
    like ``drafts/*`` matches ``drafts/foo.md`` (full-path match)
    and a pattern like ``drafts`` matches every file under
    ``drafts/`` (component match). The component pass is what makes
    ``.kb-ignore`` ergonomic for the common "skip this whole
    directory" intent without forcing the operator to write
    ``drafts/**``.
    """
    if not patterns:
        return False
    parts = rel_path.split("/")
    for pattern in patterns:
        if fnmatch.fnmatch(rel_path, pattern):
            return True
        if any(fnmatch.fnmatch(part, pattern) for part in parts):
            return True
    return False


def _build_record(path: Path, rel: str) -> KbFileRecord:
    """Read *path*, extract front-matter, return a :class:`KbFileRecord`.

    *rel* is the root-relative POSIX path; error messages name it
    instead of the absolute host path.

    The read is UTF-8 with strict decoding -- a binary file
    masquerading as ``.md`` raises :class:`UnicodeDecodeError`,
    which the caller catches and counts as an error. Front-matter
    parse failures raise :class:`KbFileParseError` chained from the
    underlying :class:`yaml.YAMLError`.

    Slug extraction order: front-matter ``slug`` key (when present
    and a non-empty string) wins over the filename stem. Either way
    the resulting value is validated against the slug regex.
    """
    try:
        raw = path.read_text(encoding="utf-8")
    except UnicodeDecodeError as exc:
        # Re-raise with the path baked into the message so the
        # caller's error string is operator-actionable. Chaining
        # preserves the original codec error for log forensics.
        raise UnicodeDecodeError(
            exc.encoding,
            exc.object,
            exc.start,
            exc.end,
            f"could not decode {rel} as UTF-8: {exc.reason}",
        ) from exc
    except OSError as exc:
        # str(OSError) includes the absolute path; rebuild the message
        # from the relative path. Same subclass, so callers can still
        # catch PermissionError and friends.
        raise type(exc)(f"could not read {rel}: {exc.strerror or type(exc).__name__}") from exc

    header, body = parse_front_matter(raw, rel)
    # A wrong header value raises LessonHeaderError (a ValueError), so the
    # file is counted as an error like any other bad file.
    metadata = normalise_lesson_header(header, allowed_reserved=frozenset({"slug", "provenance"}))
    assert_header_storable(metadata, rel)

    override = metadata.get("slug")
    if isinstance(override, str) and override:
        slug = validate_slug(override)
    else:
        slug = validate_slug(path.stem)

    return KbFileRecord(
        path=path,
        relative_path=rel,
        slug=slug,
        body=body,
        metadata=metadata,
    )


def parse_front_matter(raw: str, rel: str) -> tuple[dict[str, object], str]:
    """Split *raw* into its header fields and its body text.

    Dates and decimal numbers in a YAML header stay as the author's text
    (:class:`_HeaderYamlLoader`). *rel* names the file in the error.
    Raises :class:`KbFileParseError` when the header is not valid YAML or
    JSON, is too large or too deeply nested (:class:`_HeaderYamlLoader`),
    or when a header key is not text (an unquoted ``on:`` is the YAML
    value ``true``).
    """
    # Passing a handler skips the library's format detection. Keep the
    # detection: use the text-keeping YAML handler only when the file
    # starts with a YAML header, else let the library pick (a JSON
    # header, or no header at all).
    handler = _HEADER_HANDLER if _HEADER_HANDLER.detect(raw.strip()) else None
    # frontmatter.loads builds Post(content, handler, **header), so a
    # header field named ``content`` or ``handler``, or a key that is not
    # text, raises TypeError there. frontmatter.parse returns the pair.
    try:
        header, body = frontmatter.parse(raw, handler=handler)
    except yaml.YAMLError as exc:
        raise KbFileParseError(f"front-matter parse error in {rel}: {exc}") from exc
    except (ValueError, RecursionError) as exc:
        # A JSON header is read by the json module: a broken one raises
        # ValueError, a very deeply nested one RecursionError.
        raise KbFileParseError(f"front-matter parse error in {rel}: {type(exc).__name__}") from exc
    not_text = [key for key in header if not isinstance(key, str)]
    if not_text:
        names = ", ".join(repr(key) for key in not_text)
        raise KbFileParseError(
            f"front-matter key(s) {names} in {rel} are not text; write them with quotes"
        )
    return dict(header), body


def assert_header_storable(metadata: dict[str, object], rel: str) -> None:
    """Fail the file when a header field cannot be written to the JSON column.

    The dry run stops before the store step, so without this check it
    reports a note that the real run cannot store. The check runs in the
    walker, which both runs use, so both give the same short error.
    """
    for key, value in metadata.items():
        try:
            json.dumps({key: value}, allow_nan=False)
        except (TypeError, ValueError) as exc:
            raise KbFileParseError(
                f"front-matter field {key!r} in {rel} cannot be stored: "
                f"value of type {type(value).__name__} is not plain JSON "
                f"({type(exc).__name__}); write it as text with quotes"
            ) from exc
