# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""What the approver of ``linux.script.run`` reads about the script.

For ``linux.script.run`` the script body is the change that waits for
approval, so the park-time preview shows it. The fields are:

* ``script`` -- the script text. Values that look like secrets are replaced
  by a marker in two passes. First the shell-aware pass of
  :func:`~meho_backplane.redaction.command_line.hide_shell_script`, the
  same one the ``k8s.job.create`` preview uses for a command line: the value
  of a ``NAME=VALUE`` whose name holds a secret word (``PGPASSWORD=...``,
  ``export AWS_SECRET_ACCESS_KEY=...``), the value after a secret flag
  (``--password x``, ``sshpass -p x``), the password in ``curl -u
  user:password`` and in ``mysql -pVALUE``, the password in a URL, tokens
  with a known vendor prefix. Then the packaged default redaction policy
  that MEHO uses for error text (a bearer token, a JWT, a private key
  block, a quoted ``"password": "..."`` pair). The text is cut at
  :data:`SCRIPT_SHOWN_MAX_BYTES` bytes per page.
* ``script_pages`` -- the number of pages the shown text has. The preview
  holds page 1. :func:`script_page_fields` gives any page; the approver reads
  them in the console, in the CLI or over REST.
* ``script_bytes`` -- the size of the full script in UTF-8 bytes.
* ``script_sha256`` -- the SHA-256 of the full script as it will run, so the
  approver can compare it with a reviewed copy. Left out when values were
  hidden: with the rest of the text in view, the hash would let a reader test
  guesses of the hidden value.
* ``script_values_hidden`` / ``script_truncated`` -- ``True`` when the shown
  text differs from the script that runs. ``script_truncated`` means the text
  has more than one page.
* ``script_unavailable`` -- set, and no text shown, when the redaction pass
  fails.
* ``script_ref`` / ``script_check`` -- the reviewed source the caller named,
  and ``"matches"`` or ``"does not match"`` when the caller sent the expected
  SHA-256 of the script (``expected_sha256``).

The same pass shows two more texts to an approver:

* :func:`argument_preview_fields` -- the ``arguments`` of ``linux.script.run``
  as the words the interpreter gets, each word quoted for the shell.
* :func:`content_preview_fields` -- the ``content`` of ``linux.file.write``,
  with the same fields as the script under ``content*`` names. A config file
  holds ``password: x`` or ``requirepass x``, which the script pass keeps, so
  the value on a line whose name looks like a secret name is hidden too,
  with the lines the value goes on over (a YAML block, an open quote).

The ``env`` values are not part of this module: the preview builder in
:mod:`~meho_backplane.connectors.linux.ops_write` shows each ``env`` name with
its value.
"""

from __future__ import annotations

import hashlib
import re
import shlex
from dataclasses import dataclass
from typing import Any, Final

from meho_backplane.redaction.command_line import HIDDEN, hide_shell_script, is_secret_shaped_name
from meho_backplane.redaction.engine import redact
from meho_backplane.redaction.resolver import get_default_policy
from meho_backplane.redaction.secret_fields import scrub_secret_fields_in_text

__all__ = [
    "ARGUMENTS_GLOB_NOTE",
    "ARGUMENTS_MAX_BYTES",
    "SCRIPT_CHECK_MATCHES",
    "SCRIPT_CHECK_MISMATCH",
    "SCRIPT_MAX_BYTES",
    "SCRIPT_SHOWN_MAX_BYTES",
    "ScriptPageOutOfRangeError",
    "ShownScript",
    "argument_preview_fields",
    "argument_words",
    "arguments_have_secret_shape",
    "content_preview_fields",
    "has_secret_shape",
    "quote_word",
    "script_matches_expected",
    "script_page_fields",
    "script_preview_fields",
    "script_sha256",
    "script_too_large_message",
    "shown_script",
    "shown_script_page_fields",
]

#: The most script text, in UTF-8 bytes, one page of the approval preview holds.
SCRIPT_SHOWN_MAX_BYTES: Final[int] = 65_536

#: The longest script, in UTF-8 bytes, that ``linux.script.run`` accepts: 16 pages.
SCRIPT_MAX_BYTES: Final[int] = 1_048_576

#: The longest ``arguments`` of ``linux.script.run``, in UTF-8 bytes. The card
#: shows every word, so the arguments fit on one page.
ARGUMENTS_MAX_BYTES: Final[int] = SCRIPT_SHOWN_MAX_BYTES

SCRIPT_CHECK_MATCHES: Final[str] = "matches"
SCRIPT_CHECK_MISMATCH: Final[str] = "does not match"

_UNAVAILABLE_REASON: Final[str] = (
    "MEHO could not check the script for values that look like secrets, so it is not shown"
)

_CONTENT_UNAVAILABLE_REASON: Final[str] = (
    "MEHO could not check the content for values that look like secrets, so it is not shown"
)

#: The line the approval card shows when an argument word holds ``*``, ``?``
#: or ``[``.
ARGUMENTS_GLOB_NOTE: Final[str] = (
    "An argument holds * ? or [. The host may replace that word with the names "
    "of matching files before the script gets it."
)

#: The characters bash splits the ``arguments`` at (the default ``IFS``).
_IFS: Final[re.Pattern[str]] = re.compile(r"[ \t\n]+")

#: A config line ``name: value``, ``name = value`` or ``name value``. The name
#: may be quoted and may follow ``export`` or a YAML list ``-``. The value runs
#: to the end of the line; it is empty for a key whose value is on the next
#: lines (``password:``). Matched on one line at a time, so a long line takes
#: linear time.
_CONFIG_LINE: Final[re.Pattern[str]] = re.compile(
    r"(?P<head>(?P<indent>[ \t]*)(?:-[ \t]+)?(?:export[ \t]+)?"
    r"[\"']?(?P<name>[A-Za-z_][A-Za-z0-9_.-]*)[\"']?"
    r"(?:[ \t]*[:=][ \t]*|[ \t]+))(?P<value>[^ \t\r\n][^\r\n]*)?"
)

#: An escaped quote inside a quoted value: ``\"`` in double quotes, ``''`` in
#: single quotes (YAML).
_ESCAPED_QUOTE: Final[dict[str, re.Pattern[str]]] = {
    '"': re.compile(r"\\."),
    "'": re.compile(r"''"),
}


def script_sha256(script: str) -> str:
    """The SHA-256 hex digest of *script* in UTF-8."""
    return hashlib.sha256(script.encode("utf-8")).hexdigest()


def script_matches_expected(script: str, expected: Any) -> bool | None:
    """Whether *script* has the SHA-256 *expected*; ``None`` when none was sent.

    The comparison ignores upper and lower case and spaces around the digest.
    A value that is not a string never matches.
    """
    if expected is None:
        return None
    if not isinstance(expected, str):
        return False
    return expected.strip().lower() == script_sha256(script)


def _hide_secret_values(script: str) -> tuple[str, bool]:
    """*script* with the values that look like secrets replaced, and whether any was."""
    scrubbed = scrub_secret_fields_in_text(hide_shell_script(script))
    result = redact(scrubbed, get_default_policy())
    shown = result.redacted
    if not isinstance(shown, str):  # pragma: no cover -- str in, str out
        raise TypeError("redaction returned a non-string for a string")
    return shown, shown != script or bool(result.manifest)


def _has_quote(text: str, quote: str) -> bool:
    """Whether *text* holds *quote* that is not escaped."""
    return quote in _ESCAPED_QUOTE[quote].sub("", text)


def _value_end(lines: list[str], start: int, indent: str, value: str) -> int:
    """The index of the first line from *start* on that is not part of *value* any more.

    *value* starts on the line before *start*. It goes on over the next lines
    when it opens a quote that this line does not close (up to the line that
    does, or to the end), when the line ends with a ``\\``, and over every
    line indented more than *indent* (a YAML block ``password: |``, a folded
    value, a nested map). Blank lines inside such a block count too.
    """
    end = start
    quote = value[:1]
    if quote in _ESCAPED_QUOTE and not _has_quote(value[1:], quote):
        while end < len(lines) and not _has_quote(lines[end], quote):
            end += 1
        end = min(end + 1, len(lines))
    elif value.rstrip().endswith("\\"):
        while end < len(lines) and lines[end].rstrip().endswith("\\"):
            end += 1
        end = min(end + 1, len(lines))
    last = end
    while end < len(lines):
        line = lines[end]
        end += 1
        if not line.strip():
            continue
        if len(line) - len(line.lstrip(" \t")) <= len(indent):
            break
        last = end
    return last


def _hide_config_values(text: str) -> str:
    """*text* with the value on each line whose name looks like a secret name hidden.

    A value that goes on over more lines (:func:`_value_end`) is hidden whole:
    its first line shows the marker, and its other lines are left out.
    """
    lines = text.split("\n")
    shown: list[str] = []
    index = 0
    while index < len(lines):
        line = lines[index]
        index += 1
        match = _CONFIG_LINE.match(line)
        if match is None or not is_secret_shaped_name(match["name"]):
            shown.append(line)
            continue
        value = match["value"] or ""
        end = _value_end(lines, index, match["indent"], value)
        if value or end > index:
            line = f"{match['head']}{HIDDEN}{line[match.end() :]}"
        shown.append(line)
        index = end
    return "\n".join(shown)


def has_secret_shape(text: str) -> bool:
    """Whether *text* holds a value the script preview would hide as a secret.

    The same rules as for the script text: a secret on a command line, a
    password in a URL, a JWT, a bearer token, a private key block, a token
    with a known vendor prefix.
    """
    return _hide_secret_values(text)[1]


def _hide_argument_values(words: list[str]) -> tuple[str, bool]:
    """The argument *words* quoted for the shell, with the values that look like secrets hidden.

    Also whether any value was hidden. The script pass reads the quoted
    words, so it reads the words the interpreter gets: a line break between
    ``--password`` and its value does not end a command, and ``;`` or ``|``
    inside a word is plain text.
    """
    return _hide_secret_values(" ".join(shlex.quote(word) for word in words))


def arguments_have_secret_shape(arguments: str) -> bool:
    """Whether the ``arguments`` of ``linux.script.run`` hold a value the preview would hide.

    The rules of :func:`has_secret_shape`, read over the words the interpreter
    gets (:func:`argument_words`), so ``--password``, a line break and a value
    count as the flag and its value.
    """
    return _hide_argument_values(argument_words(arguments))[1]


def script_too_large_message(size: int) -> str:
    """The plain refusal text for a script of *size* bytes (more than the limit)."""
    return (
        f"The script is {size:,} bytes. MEHO accepts at most {SCRIPT_MAX_BYTES:,} bytes "
        "(1 MiB) for linux.script.run. Keep the script shorter, for example copy a "
        "large file to the host first."
    )


class ScriptPageOutOfRangeError(ValueError):
    """The page asked for is not one of the pages of the script."""

    def __init__(self, page: int, pages: int) -> None:
        super().__init__(f"The script has {pages} page(s). Page {page} does not exist.")
        self.page = page
        self.pages = pages


def _pages(text: str, page_bytes: int) -> list[str]:
    """*text* cut into pages of at most *page_bytes* UTF-8 bytes.

    A border never splits a UTF-8 character, and the pages joined are *text*.
    An empty text is one empty page.
    """
    data = text.encode("utf-8")
    if len(data) <= page_bytes:
        return [text]
    pages: list[str] = []
    start = 0
    while start < len(data):
        end = min(start + page_bytes, len(data))
        # 0b10xxxxxx is the middle of a character: step back to its start.
        while end < len(data) and (data[end] & 0xC0) == 0x80:
            end -= 1
        pages.append(data[start:end].decode("utf-8"))
        start = end
    return pages


@dataclass(frozen=True)
class ShownScript:
    """A script as the approver sees it: values hidden, cut into pages.

    It holds no value that looks like a secret, so it may be kept for later
    page reads (:func:`shown_script_page_fields`). ``pages`` is ``None`` when
    the redaction pass failed: then no text and no hash is shown.
    """

    script_bytes: int
    pages: tuple[str, ...] | None
    values_hidden: bool
    sha256: str | None


def shown_script(script: str, *, config: bool = False) -> ShownScript:
    """Run the redaction pass over the whole *script* once and cut the result into pages.

    Values that look like secrets are hidden over the whole script first, then
    the hidden text is cut into pages, so a secret that crosses a page border
    is hidden. ``sha256`` is the hash of the whole script, left out when values
    were hidden. With *config* the text is a file body: the value on a line
    whose name looks like a secret name is hidden first.
    """
    # A lone surrogate has no UTF-8 form; count it as its 3 bytes.
    size = len(script.encode("utf-8", "surrogatepass"))
    try:
        shown, hidden = _hide_secret_values(_hide_config_values(script) if config else script)
        hidden = hidden or shown != script
        return ShownScript(
            script_bytes=size,
            pages=tuple(_pages(shown, SCRIPT_SHOWN_MAX_BYTES)),
            values_hidden=hidden,
            sha256=None if hidden else script_sha256(script),
        )
    except Exception:
        # Fail closed: without the redaction pass, or for a text that is not
        # valid UTF-8, show no text and no hash.
        return ShownScript(script_bytes=size, pages=None, values_hidden=False, sha256=None)


def shown_script_page_fields(shown: ShownScript, page: int = 1) -> dict[str, Any]:
    """The script fields for page *page* (from 1) of *shown*.

    Raises :class:`ScriptPageOutOfRangeError` when *page* is not a page of the
    text.
    """
    fields: dict[str, Any] = {"script_bytes": shown.script_bytes}
    if shown.pages is None:
        if page != 1:
            raise ScriptPageOutOfRangeError(page, 1)
        fields["script_unavailable"] = _UNAVAILABLE_REASON
        return fields
    if not 1 <= page <= len(shown.pages):
        raise ScriptPageOutOfRangeError(page, len(shown.pages))
    fields["script"] = shown.pages[page - 1]
    fields["script_pages"] = len(shown.pages)
    if shown.values_hidden:
        fields["script_values_hidden"] = True
    if shown.sha256 is not None:
        fields["script_sha256"] = shown.sha256
    return fields


def script_page_fields(script: str, page: int = 1) -> dict[str, Any]:
    """The script fields for page *page* (from 1) of *script*.

    :func:`shown_script`, then :func:`shown_script_page_fields`. Raises
    :class:`ScriptPageOutOfRangeError` when *page* is not a page of the text.
    """
    return shown_script_page_fields(shown_script(script), page)


def script_preview_fields(params: dict[str, Any]) -> dict[str, Any]:
    """The script fields of the ``linux.script.run`` approval preview.

    *params* must hold ``script`` as a string. See the module docstring for
    the fields.
    """
    script: str = params["script"]
    fields = script_page_fields(script, 1)
    if fields.get("script_pages", 1) > 1:
        fields["script_truncated"] = True
    script_ref = params.get("script_ref")
    if isinstance(script_ref, str) and script_ref:
        fields["script_ref"] = script_ref
    matches = script_matches_expected(script, params.get("expected_sha256"))
    if matches is not None:
        fields["script_check"] = SCRIPT_CHECK_MATCHES if matches else SCRIPT_CHECK_MISMATCH
    return fields


def content_preview_fields(content: str) -> dict[str, Any]:
    """The content fields of the ``linux.file.write`` approval preview.

    The script fields of page 1 under ``content*`` names: ``content``,
    ``content_bytes``, ``content_pages``, ``content_sha256``,
    ``content_values_hidden``, ``content_truncated`` (more than one page) and
    ``content_unavailable`` (the redaction pass failed).
    """
    fields = shown_script_page_fields(shown_script(content, config=True), 1)
    if "script_unavailable" in fields:
        fields["script_unavailable"] = _CONTENT_UNAVAILABLE_REASON
    if fields.get("script_pages", 1) > 1:
        fields["script_truncated"] = True
    return {"content" + key.removeprefix("script"): value for key, value in fields.items()}


def argument_words(arguments: str) -> list[str]:
    """The words bash makes of *arguments*: split at spaces, tabs and line breaks."""
    return [word for word in _IFS.split(arguments) if word]


def quote_word(word: str) -> str:
    """*word* quoted so a shell reads it back as the same word, and a person sees every character.

    A word of printable characters gets :func:`shlex.quote`. A word with a
    control character, a line break or an invisible format character (such
    as a right-to-left mark) gets bash ``$'...'`` quoting, with each such
    character written as an escape (``\\x1b``, ``\\u202e``), so it cannot
    change how the rest of the card looks. ``\\xNN`` is one byte in bash, so
    it is used only below 0x80; any other character is a ``\\u`` escape.
    """
    if word.isprintable():
        return shlex.quote(word)
    out: list[str] = []
    for ch in word:
        if ch in "\\'":
            out.append("\\" + ch)
        elif ch.isprintable():
            out.append(ch)
        elif ord(ch) < 0x80:
            out.append(f"\\x{ord(ch):02x}")
        elif ord(ch) < 0x10000:
            out.append(f"\\u{ord(ch):04x}")
        else:
            out.append(f"\\U{ord(ch):08x}")
    return "$'" + "".join(out) + "'"


def argument_preview_fields(arguments: str) -> dict[str, Any]:
    """The argument fields of the ``linux.script.run`` approval preview.

    * ``arguments`` -- the words the interpreter gets after the script path,
      each one quoted by :func:`quote_word`, joined by one space. Values that
      look like secrets are replaced by a marker (the script pass).
    * ``argument_count`` -- the number of words.
    * ``arguments_values_hidden`` -- ``True`` when a value was replaced.
    * ``arguments_note`` -- :data:`ARGUMENTS_GLOB_NOTE`, when a word holds
      ``*``, ``?`` or ``[``.
    * ``arguments_unavailable`` -- set, and no words shown, when the
      redaction pass fails or the text is not valid UTF-8.

    The params check of ``linux.script.run`` refuses arguments over
    :data:`ARGUMENTS_MAX_BYTES` or with a lone surrogate before this runs.
    """
    words = argument_words(arguments)
    fields: dict[str, Any] = {
        "argument_bytes": len(arguments.encode("utf-8", "surrogatepass")),
        "argument_count": len(words),
    }
    try:
        arguments.encode("utf-8")
        text, hidden = _hide_argument_values(words)
        shown = shlex.split(text)
    except Exception:
        # Fail closed: without the redaction pass, show no words.
        fields["arguments_unavailable"] = (
            "MEHO could not check the arguments for values that look like secrets, "
            "so they are not shown"
        )
        return fields
    fields["arguments"] = " ".join(quote_word(word) for word in shown)
    if hidden:
        fields["arguments_values_hidden"] = True
    if any(ch in word for word in words for ch in "*?["):
        fields["arguments_note"] = ARGUMENTS_GLOB_NOTE
    return fields
