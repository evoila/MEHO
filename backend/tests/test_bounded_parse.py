# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The bounded YAML and ZIP readers of the connector kit.

``safe_yaml_load`` and ``read_zip_member_bounded`` must refuse a small input
that stands for a huge one (an alias bomb, deep nesting, a ZIP member that
unpacks a thousand times), refuse it fast, and raise one error type with a
message that never quotes the input. Normal input must read as before.
"""

from __future__ import annotations

import io
import random
import stat
import struct
import time
import warnings
import zipfile
import zlib
from typing import Any

import meho_connector_kit as kit
import pytest
import yaml

from meho_backplane.connectors._shared.bounded_parse import (
    YAML_MAX_ALIASES,
    YamlLimitError,
    YamlReadError,
    ZipReadError,
    read_zip_member_bounded,
    safe_yaml_load,
)
from meho_backplane.connectors.github.workflow_check import workflow_events
from meho_backplane.connectors.kubernetes import wcp
from meho_backplane.connectors.kubernetes.kubeconfig import parse_kubeconfig_yaml

#: A made-up secret. It must never show in an error message.
_CANARY = "made-up-secret-DO-NOT-LEAK"  # gitleaks:allow NOSONAR

#: Five levels of ten aliases each: 1 KB of text, 100 000 values written out.
_ALIAS_BOMB = (
    f"a: &a [{_CANARY}, x, x, x, x, x, x, x, x, x]\n"
    "b: &b [*a, *a, *a, *a, *a, *a, *a, *a, *a, *a]\n"
    "c: &c [*b, *b, *b, *b, *b, *b, *b, *b, *b, *b]\n"
    "d: &d [*c, *c, *c, *c, *c, *c, *c, *c, *c, *c]\n"
    "e: &e [*d, *d, *d, *d, *d, *d, *d, *d, *d, *d]\n"
    "f: [*e, *e, *e, *e, *e, *e, *e, *e, *e, *e]\n"
)

_KUBECONFIG = """
apiVersion: v1
kind: Config
clusters:
- name: lab
  cluster:
    server: https://k8s.example.invalid:6443
    certificate-authority-data: LS0tLS1CRUdJTiBDRVJUSUZJQ0FURS0tLS0t
contexts:
- name: lab
  context: {cluster: lab, user: reader}
current-context: lab
users:
- name: reader
  user: {token: placeholder}
"""


def _refused_fast(text: str | bytes, **limits: int) -> YamlLimitError:
    start = time.monotonic()
    with pytest.raises(YamlLimitError) as info:
        safe_yaml_load(text, **limits)
    assert time.monotonic() - start < 2.0
    assert _CANARY not in str(info.value)
    return info.value


# --- safe_yaml_load: refused ------------------------------------------------


def test_alias_bomb_is_refused_before_it_grows() -> None:
    error = _refused_fast(_ALIAS_BOMB, max_aliases=1000)
    assert "values" in str(error)


def test_alias_bomb_is_refused_by_the_alias_count_too() -> None:
    error = _refused_fast(_ALIAS_BOMB)
    assert "aliases" in str(error)


def test_merge_keys_count_as_aliases() -> None:
    text = "base: &b {k: v}\n" + "".join(f"i{n}: {{<<: *b}}\n" for n in range(101))
    _refused_fast(text)


@pytest.mark.parametrize(
    "text",
    [
        "[" * 100_000,
        "{a: " * 50_000,
        "".join("  " * depth + "- \n" for depth in range(200)),
    ],
    ids=["flow-lists", "flow-maps", "block-lists"],
)
def test_deep_nesting_is_refused_without_recursion_error(text: str) -> None:
    error = _refused_fast(text)
    assert "deeper than 64" in str(error)


def test_nesting_at_the_limit_reads() -> None:
    assert safe_yaml_load("[" * 63 + "]" * 63) is not None


def test_oversize_text_is_refused_as_str_and_bytes() -> None:
    text = f"k: {_CANARY}" + "a" * (1024 * 1024)
    _refused_fast(text)
    _refused_fast(text.encode())


def test_size_limit_counts_utf8_bytes_not_characters() -> None:
    text = "k: " + "é" * 600  # 603 characters, 1203 bytes
    assert safe_yaml_load(text, max_bytes=1203) == {"k": "é" * 600}
    _refused_fast(text, max_bytes=1000)


def test_too_many_values_without_aliases_is_refused() -> None:
    _refused_fast("[" + ", ".join(["x"] * 200) + "]", max_nodes=100)


def test_limit_error_is_a_read_error_and_a_yaml_error() -> None:
    assert issubclass(YamlLimitError, YamlReadError)
    assert issubclass(YamlReadError, yaml.YAMLError)


@pytest.mark.parametrize("text", [None, 12, {"a": 1}, ["a"]])
def test_wrong_type_is_refused(text: Any) -> None:
    with pytest.raises(TypeError):
        safe_yaml_load(text)


def test_python_tags_stay_refused() -> None:
    with pytest.raises(yaml.YAMLError):
        safe_yaml_load("!!python/object/apply:os.system ['true']")


@pytest.mark.parametrize("text", ["a: [1, 2", "a: *missing", "---\na\n---\nb\n", "\x00"], ids=str)
def test_bad_yaml_raises_the_read_error(text: str) -> None:
    with pytest.raises(YamlReadError):
        safe_yaml_load(text)


def test_bad_bytes_raise_the_read_error() -> None:
    with pytest.raises(YamlReadError):
        safe_yaml_load(b"k: \xff\xfe" + _CANARY.encode())


@pytest.mark.parametrize(
    "text",
    ["&a [*a, *a]", "&a {<<: *a}", "a: &a {b: [x, *a]}", "&a [&b [*a]]"],
    ids=["list", "merge-key", "nested", "outer-from-inner"],
)
def test_alias_to_a_block_that_holds_it_is_refused(text: str) -> None:
    error = _refused_fast(text)
    assert "holds the alias" in str(error)


def test_aliases_count_toward_the_nesting_limit() -> None:
    # Each level nests the one before it twice as deep: 4 aliases, nesting 80.
    text = "a: &a [[[[[1]]]]]\nb: &b [[[[[*a]]]]]\nc: &c [[[[[[*b, *b]]]]]]\n" + (
        "d: " + "[" * 60 + "*c" + "]" * 60 + "\n"
    )
    error = _refused_fast(text)
    assert "deeper than 64" in str(error)


def test_alias_nesting_up_to_the_limit_reads() -> None:
    text = "a: &a " + "[" * 30 + "1" + "]" * 30 + "\nb: " + "[" * 32 + "*a" + "]" * 32 + "\n"
    assert safe_yaml_load(text) is not None


@pytest.mark.parametrize(
    "template",
    [
        "token: [{secret}",
        "token: {secret}: oops",
        "x: *{secret}",
        "x: !!int {secret}",
        "x: !!float {secret}",
        "x: !!binary {secret}!",
        "x: !!timestamp 2026-{secret}",
        "x: !{secret} 1",
        "x: !!python/name:{secret} 1",
        "{{a: 1, a: {secret}",
        "x: '{secret}",
        '"\\x{secret}"',
        "%YAML 1.{secret}\n--- x",
    ],
)
def test_read_errors_never_quote_the_text(template: str) -> None:
    with pytest.raises(YamlReadError) as info:
        safe_yaml_load(template.format(secret=_CANARY))
    assert _CANARY not in str(info.value)
    assert _CANARY not in repr(info.value)
    assert info.value.__cause__ is None
    assert info.value.__suppress_context__ is True


def test_read_error_names_the_line_and_column() -> None:
    with pytest.raises(YamlReadError, match=r"\(line 2, column 4\)$"):
        safe_yaml_load("a: 1\nb: !!int nope\n")


def test_text_with_no_document_reads_as_the_default() -> None:
    no_document = object()
    assert safe_yaml_load("", default=no_document) is no_document
    assert safe_yaml_load("# only a comment\n", default=no_document) is no_document
    assert safe_yaml_load("~\n", default=no_document) is None


# --- safe_yaml_load: read like yaml.safe_load --------------------------------


@pytest.mark.parametrize(
    "text",
    [
        "",
        "plain",
        "k: v\nn: 1\nlist: [a, b]\n",
        "base: &b {k: v}\nchild: {<<: *b, extra: 1}\n",
        "on:\n  push:\n    branches: [main]\njobs: {}\n",
        _KUBECONFIG,
    ],
    ids=["empty", "scalar", "map", "merge-key", "workflow", "kubeconfig"],
)
def test_normal_yaml_reads_like_safe_load(text: str) -> None:
    assert safe_yaml_load(text) == yaml.safe_load(text)


def test_aliases_up_to_the_limit_read() -> None:
    text = "a: &a 1\nb: [" + ", ".join(["*a"] * YAML_MAX_ALIASES) + "]\n"
    assert safe_yaml_load(text)["b"] == [1] * YAML_MAX_ALIASES


def test_counts_start_again_on_each_call() -> None:
    # Two callers (for example in two tenants) each get the full limits.
    text = "a: &a 1\nb: [" + ", ".join(["*a"] * 60) + "]\n"
    assert safe_yaml_load(text) == safe_yaml_load(text)


# --- read_zip_member_bounded ---------------------------------------------------


def _zip(members: dict[str, bytes], method: int = zipfile.ZIP_DEFLATED) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", method) as zf:
        for name, data in members.items():
            zf.writestr(name, data)
    return buf.getvalue()


def _patch_headers(data: bytes, local_at: int, central_at: int, fmt: str, value: int) -> bytes:
    """Set one field in the local and the central header of the only member."""
    out = bytearray(data)
    struct.pack_into(fmt, out, out.find(b"PK\x03\x04") + local_at, value)
    struct.pack_into(fmt, out, out.find(b"PK\x01\x02") + central_at, value)
    return bytes(out)


def test_member_reads() -> None:
    archive = _zip({"spec.json": b'{"openapi": "3.1.0"}', "other": b"x"})
    assert read_zip_member_bounded(archive, "spec.json") == b'{"openapi": "3.1.0"}'
    assert read_zip_member_bounded(bytearray(archive), "other") == b"x"


def test_small_member_that_packs_well_reads() -> None:
    assert read_zip_member_bounded(_zip({"a": b" " * 60_000}), "a") == b" " * 60_000


def test_ratio_bomb_is_refused() -> None:
    archive = _zip({"bomb": b"\0" * (5 * 1024 * 1024)})
    assert len(archive) < 10_000
    with pytest.raises(ZipReadError, match="100 times"):
        read_zip_member_bounded(archive, "bomb")


def test_member_over_the_size_limit_is_refused() -> None:
    archive = _zip({"big": bytes(range(256)) * 100}, method=zipfile.ZIP_STORED)
    with pytest.raises(ZipReadError, match="more than 1000 bytes"):
        read_zip_member_bounded(archive, "big", max_member_bytes=1000)


def test_archive_over_the_size_limit_is_refused() -> None:
    with pytest.raises(ZipReadError, match="larger than"):
        read_zip_member_bounded(_zip({"a": b"x" * 2000}), "a", max_archive_bytes=100)


def test_archive_with_too_many_entries_is_refused() -> None:
    archive = _zip({f"f{n}": b"" for n in range(11)})
    with pytest.raises(ZipReadError, match="more than 10 entries"):
        read_zip_member_bounded(archive, "f0", max_entries=10)


def test_missing_member_is_refused() -> None:
    with pytest.raises(ZipReadError, match="no member"):
        read_zip_member_bounded(_zip({"a": b"x"}), "b")


def test_duplicate_member_name_is_refused() -> None:
    buf = io.BytesIO()
    with warnings.catch_warnings(), zipfile.ZipFile(buf, "w") as zf:
        warnings.simplefilter("ignore")
        zf.writestr("a", b"first")
        zf.writestr("a", b"second")
    with pytest.raises(ZipReadError, match="more than one"):
        read_zip_member_bounded(buf.getvalue(), "a")


def test_encrypted_member_is_refused() -> None:
    archive = _patch_headers(_zip({"a": b"x"}), 6, 8, "<H", 0x1)
    with pytest.raises(ZipReadError, match="encrypted"):
        read_zip_member_bounded(archive, "a")


def test_unknown_compression_is_refused() -> None:
    archive = _patch_headers(_zip({"a": b"x"}), 8, 10, "<H", 99)
    with pytest.raises(ZipReadError):
        read_zip_member_bounded(archive, "a")


_OTHER_METHODS = [
    zipfile.ZIP_BZIP2,
    zipfile.ZIP_LZMA,
    *([zipfile.ZIP_ZSTANDARD] if hasattr(zipfile, "ZIP_ZSTANDARD") else []),
]


@pytest.mark.parametrize("method", _OTHER_METHODS)
def test_member_packed_with_another_method_is_refused(method: int) -> None:
    # These unpackers take no output cap: a small bomb would fill memory.
    archive = _zip({"bomb": b"\0" * (20 * 1024 * 1024)}, method=method)
    with pytest.raises(ZipReadError, match="other than stored or deflate"):
        read_zip_member_bounded(archive, "bomb")


def test_member_whose_size_lies_is_refused() -> None:
    # The headers claim 1000 bytes; the data unpacks to 200 000.
    archive = _patch_headers(_zip({"a": b"A" * 200_000}), 22, 24, "<I", 1000)
    with pytest.raises(ZipReadError):
        read_zip_member_bounded(archive, "a")


def test_member_whose_size_and_checksum_lie_is_refused_not_cut_short() -> None:
    # The headers claim the first 1000 bytes, with their checksum; the data
    # unpacks to 200 000. zipfile would return the 1000 bytes.
    data = random.Random(0).randbytes(200_000)
    archive = _patch_headers(_zip({"a": data}), 22, 24, "<I", 1000)
    archive = _patch_headers(archive, 14, 16, "<I", zlib.crc32(data[:1000]))
    with pytest.raises(ZipReadError, match="size or checksum"):
        read_zip_member_bounded(archive, "a")


def test_member_whose_checksum_lies_is_refused() -> None:
    archive = _patch_headers(_zip({"a": b"x" * 100}), 14, 16, "<I", 12345)
    with pytest.raises(ZipReadError, match="size or checksum"):
        read_zip_member_bounded(archive, "a")


@pytest.mark.parametrize("method", [zipfile.ZIP_DEFLATED, zipfile.ZIP_STORED])
def test_damaged_member_data_is_refused(method: int) -> None:
    data = random.Random(1).randbytes(5000)
    archive = bytearray(_zip({"a": data}, method=method))
    at = archive.find(b"PK\x03\x04") + 30 + 1 + 10
    archive[at : at + 20] = b"\xff" * 20
    with pytest.raises(ZipReadError):
        read_zip_member_bounded(bytes(archive), "a")


def test_deflate_stream_cut_short_is_refused() -> None:
    data = random.Random(2).randbytes(5000)
    packed = zlib.compressobj(9, zlib.DEFLATED, -zlib.MAX_WBITS).compress(data)  # no flush
    info = zipfile.ZipInfo("a")
    info.compress_type = zipfile.ZIP_STORED
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr(info, packed)
    # Mark the member as deflate; the stream has no end.
    archive = _patch_headers(buf.getvalue(), 8, 10, "<H", zipfile.ZIP_DEFLATED)
    with pytest.raises(ZipReadError, match="broken"):
        read_zip_member_bounded(archive, "a")


def test_folder_member_is_refused() -> None:
    with pytest.raises(ZipReadError, match="not a plain file"):
        read_zip_member_bounded(_zip({"d/": b""}), "d/")


@pytest.mark.parametrize("kind", [stat.S_IFLNK, stat.S_IFCHR, stat.S_IFIFO])
def test_link_or_device_member_is_refused(kind: int) -> None:
    info = zipfile.ZipInfo("a")
    info.external_attr = (kind | 0o777) << 16
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr(info, b"/etc/passwd")
    with pytest.raises(ZipReadError, match="not a plain file"):
        read_zip_member_bounded(buf.getvalue(), "a")


@pytest.mark.parametrize("name", ["../a", "x/../../a", "/etc/a", "x\\a", ".."])
def test_member_with_an_unsafe_name_is_refused(name: str) -> None:
    buf = io.BytesIO()
    with warnings.catch_warnings(), zipfile.ZipFile(buf, "w") as zf:
        warnings.simplefilter("ignore")
        zf.writestr(zipfile.ZipInfo(name), b"x")
    with pytest.raises(ZipReadError, match="plain relative path"):
        read_zip_member_bounded(buf.getvalue(), name)


def test_member_name_with_nul_is_refused() -> None:
    archive = _zip({"aXb": b"x"}).replace(b"aXb", b"a\0b")
    with pytest.raises(ZipReadError):
        read_zip_member_bounded(archive, "a")


def test_entry_count_is_checked_before_zipfile_reads_the_list(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    archive = _zip({f"f{n}": b"" for n in range(11)})

    def _must_not_run(*_args: object, **_kwargs: object) -> None:
        raise AssertionError("zipfile read the entry list")

    monkeypatch.setattr(zipfile, "ZipFile", _must_not_run)
    with pytest.raises(ZipReadError, match="more than 10 entries"):
        read_zip_member_bounded(archive, "f0", max_entries=10)


def test_stored_member_reads() -> None:
    data = random.Random(3).randbytes(70_000)
    assert read_zip_member_bounded(_zip({"a": data}, method=zipfile.ZIP_STORED), "a") == data


def test_member_written_as_a_stream_reads() -> None:
    # A writer that cannot seek puts the sizes after the data (bit 3).
    class _NoSeek(io.RawIOBase):
        def __init__(self) -> None:
            self.data = bytearray()

        def writable(self) -> bool:
            return True

        def write(self, b: Any) -> int:
            self.data += b
            return len(b)

    out = _NoSeek()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as zf, zf.open("a", "w") as f:
        f.write(b"streamed " * 100)
    assert read_zip_member_bounded(bytes(out.data), "a") == b"streamed " * 100


def test_member_with_zip64_sizes_reads() -> None:
    buf = io.BytesIO()
    with (
        zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf,
        zf.open("a", "w", force_zip64=True) as f,
    ):
        f.write(b"big-ready " * 100)
    assert read_zip_member_bounded(buf.getvalue(), "a") == b"big-ready " * 100


def test_member_after_leading_bytes_reads() -> None:
    # A self-unpacking archive has a program before the ZIP data.
    archive = b"#!/bin/sh\nexit 0\n" + _zip({"a": b"payload"})
    assert read_zip_member_bounded(archive, "a") == b"payload"


@pytest.mark.parametrize("member", [None, b"a", 1])
def test_member_name_of_wrong_type_is_refused(member: Any) -> None:
    with pytest.raises(TypeError):
        read_zip_member_bounded(_zip({"a": b"x"}), member)


@pytest.mark.parametrize(
    "archive",
    [b"", b"not a zip", _zip({"a": b"x" * 5000})[:-30]],
    ids=["empty", "text", "cut-short"],
)
def test_broken_archive_is_refused(archive: bytes) -> None:
    with pytest.raises(ZipReadError):
        read_zip_member_bounded(archive, "a")


@pytest.mark.parametrize("archive", [None, "PK", 12])
def test_archive_of_wrong_type_is_refused(archive: Any) -> None:
    with pytest.raises(TypeError):
        read_zip_member_bounded(archive, "a")


def test_zip_errors_never_quote_the_member() -> None:
    archive = _zip({"a": _CANARY.encode() + b"\0" * (5 * 1024 * 1024)})
    with pytest.raises(ZipReadError) as info:
        read_zip_member_bounded(archive, "a")
    assert _CANARY not in str(info.value)


def _name_differs(archive: bytes) -> bytes:
    """*archive* with the member's own header naming another file."""
    out = bytearray(archive)
    at = out.find(b"PK\x03\x04") + 30
    out[at] = ord("Z")
    return bytes(out)


@pytest.mark.parametrize(
    "damage",
    [
        lambda a: a,
        _name_differs,
        lambda a: a[:-40],
        lambda a: _patch_headers(a, 8, 10, "<H", 99),
    ],
    ids=["missing", "header-name-differs", "cut-short", "unknown-method"],
)
def test_zip_errors_never_quote_a_member_name(damage: Any) -> None:
    archive = damage(_zip({_CANARY: b"x" * 100}))
    asked = "other" if damage is not _name_differs else _CANARY
    for name in (asked, _CANARY):
        try:
            read_zip_member_bounded(archive, name)
        except ZipReadError as error:
            assert _CANARY not in str(error)
            assert error.__cause__ is None


# --- the kit and the connectors use them ---------------------------------------


def test_kit_exports_the_helpers() -> None:
    assert kit.safe_yaml_load is safe_yaml_load
    assert kit.read_zip_member_bounded is read_zip_member_bounded
    assert kit.YamlLimitError is YamlLimitError
    assert kit.YamlReadError is YamlReadError
    assert kit.ZipReadError is ZipReadError


def test_github_workflow_check_refuses_an_alias_bomb() -> None:
    with pytest.raises(ValueError, match="not valid YAML"):
        workflow_events("on: push\n" + _ALIAS_BOMB)


def test_kubeconfig_refuses_deep_nesting() -> None:
    with pytest.raises(ValueError, match="failed to parse"):
        parse_kubeconfig_yaml("[" * 10_000)


def test_wcp_login_refuses_an_alias_bomb() -> None:
    with pytest.raises(wcp.WcpLoginError, match="failed to parse"):
        wcp._coerce_kube_config(_ALIAS_BOMB)
