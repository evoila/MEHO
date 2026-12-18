# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Tests for connector guides: the file contract, loading, version matching
and the op ID check."""

from __future__ import annotations

from pathlib import Path

import pytest

from meho_backplane.connectors.guides import (
    GuideError,
    GuideOpError,
    discover_connector_guides,
    filter_guides_for_estate,
    load_guides_from_dirs,
    parse_guide,
    validate_guide_operations,
)

_FRONT = """\
id: {id}
title: Move all VMs off a host
when_to_use: A host must go into maintenance mode.
applies_to:
{applies_to}
operations:
  - vmware.host.list
  - vmware.vm.migrate
"""
_ONE_CONNECTOR = '  - connector: vmware\n    versions: ">=8.0,<10.0"'


def _guide_text(
    *,
    guide_id: str = "vmware.host.safe-evacuate",
    applies_to: str = _ONE_CONNECTOR,
    body: str = "Run `vmware.host.list` first, then `vmware.vm.migrate`.",
) -> str:
    return f"---\n{_FRONT.format(id=guide_id, applies_to=applies_to)}---\n{body}\n"


def _write(folder: Path, name: str, text: str) -> Path:
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / name
    path.write_text(text, encoding="utf-8")
    return path


# --- the file contract ---------------------------------------------------


def test_valid_single_connector_guide() -> None:
    guide = parse_guide(_guide_text(), "g.md")
    assert guide.id == "vmware.host.safe-evacuate"
    assert guide.operations == ("vmware.host.list", "vmware.vm.migrate")
    assert [(a.connector, a.versions) for a in guide.applies_to] == [("vmware", ">=8.0,<10.0")]
    assert guide.body.startswith("Run ")


def test_valid_cross_connector_guide() -> None:
    applies = _ONE_CONNECTOR + '\n  - connector: kubernetes\n    versions: "*"'
    guide = parse_guide(_guide_text(applies_to=applies), "g.md")
    assert {a.connector for a in guide.applies_to} == {"vmware", "kubernetes"}


@pytest.mark.parametrize(
    ("text", "reason"),
    [
        ("no front block\n", "front block"),
        ("---\nid: [unclosed\n---\nbody\n", "not valid YAML"),
        ("---\n- a list\n---\nbody\n", "must be a mapping"),
        ("---\n\n---\nbody\n", "must be a mapping"),
        (_guide_text(body="   "), "body is empty"),
        (_guide_text(guide_id="VMware.Host"), "dotted lowercase"),
        (_guide_text(guide_id="vmware"), "dotted lowercase"),
        (_guide_text(guide_id="vmware..host"), "dotted lowercase"),
        (_guide_text(applies_to="  []"), "applies_to must be a non-empty list"),
        (_guide_text(applies_to="  - vmware"), "must be mappings"),
        (_guide_text(applies_to="  - connector: vmware"), "missing versions"),
        (
            _guide_text(applies_to="  - connector: vmware\n    versions: '*'\n    extra: 1"),
            "unknown keys extra",
        ),
        (_guide_text(applies_to="  - connector: VMware\n    versions: '*'"), "connector name"),
        (_guide_text(applies_to="  - connector: vmware\n    versions: '8.0'"), "version range"),
        (_guide_text(applies_to="  - connector: vmware\n    versions: '>=x'"), "version range"),
        (_guide_text(applies_to="  - connector: vmware\n    versions: 8"), "must be text"),
        (_guide_text(applies_to="  - connector: vmware\n    versions: *"), "not valid YAML"),
    ],
)
def test_bad_guide_is_refused(text: str, reason: str) -> None:
    with pytest.raises(GuideError, match=r"g\.md") as info:
        parse_guide(text, "g.md")
    assert reason in info.value.reason


@pytest.mark.parametrize("key", ["id", "title", "when_to_use", "applies_to", "operations"])
def test_missing_key_is_refused(key: str) -> None:
    lines = _guide_text().split("\n")
    start = next(i for i, line in enumerate(lines) if line.startswith(f"{key}:"))
    end = start + 1
    while lines[end].startswith("  "):
        end += 1
    text = "\n".join(lines[:start] + lines[end:])
    with pytest.raises(GuideError) as info:
        parse_guide(text, "g.md")
    assert f"missing {key}" in info.value.reason


def test_unknown_key_is_refused() -> None:
    text = _guide_text().replace("title:", "owner: someone\ntitle:", 1)
    with pytest.raises(GuideError) as info:
        parse_guide(text, "g.md")
    assert "unknown keys owner" in info.value.reason


@pytest.mark.parametrize(
    ("old", "new", "reason"),
    [
        ("title: Move all VMs off a host", "title: ''", "title must be non-empty text"),
        ("title: Move all VMs off a host", "title: null", "title must be non-empty text"),
        ("when_to_use: A host", "when_to_use: [a]\n#", "when_to_use must be non-empty"),
        ("  - vmware.vm.migrate", "  - vmware.host.list", "op ID twice"),
        ("  - vmware.vm.migrate", "  - 42", "not an op ID"),
        ("  - vmware.vm.migrate", "  - NotAnOp", "not an op ID"),
    ],
)
def test_wrong_value_types_are_refused(old: str, new: str, reason: str) -> None:
    with pytest.raises(GuideError) as info:
        parse_guide(_guide_text().replace(old, new, 1), "g.md")
    assert reason in info.value.reason


def test_made_up_secret_is_refused_and_not_echoed() -> None:
    made_up = "Zq8vN3kLp0Xr7TmW2yHs"
    text = _guide_text(body=f"Sign in with password: {made_up}")
    with pytest.raises(GuideError) as info:
        parse_guide(text, "g.md")
    assert "secret" in info.value.reason
    assert made_up not in str(info.value)


def test_placeholder_is_not_a_secret() -> None:
    parse_guide(_guide_text(body="Sign in with password: <password>"), "g.md")


# --- loading -------------------------------------------------------------


def test_load_from_dirs_skips_missing_folder_and_reads_md_only(tmp_path: Path) -> None:
    folder = tmp_path / "vmware" / "guides"
    _write(folder, "b.md", _guide_text(guide_id="vmware.host.b"))
    _write(folder, "a.md", _guide_text(guide_id="vmware.host.a"))
    _write(folder, "notes.txt", "not a guide")
    guides = load_guides_from_dirs([folder, tmp_path / "absent"])
    assert [g.id for g in guides] == ["vmware.host.a", "vmware.host.b"]


def test_duplicate_id_across_folders_is_refused(tmp_path: Path) -> None:
    first = _write(tmp_path / "one", "a.md", _guide_text())
    _write(tmp_path / "two", "a.md", _guide_text())
    with pytest.raises(GuideError) as info:
        load_guides_from_dirs([tmp_path / "one", tmp_path / "two"])
    assert str(first) in info.value.reason


def test_one_bad_file_stops_the_load(tmp_path: Path) -> None:
    _write(tmp_path, "a.md", _guide_text())
    _write(tmp_path, "b.md", "---\nid: x\n---\nbody\n")
    with pytest.raises(GuideError, match=r"b\.md"):
        load_guides_from_dirs([tmp_path])


def test_file_that_is_not_utf8_is_refused(tmp_path: Path) -> None:
    tmp_path.joinpath("a.md").write_bytes(b"\xff\xfe\x00")
    with pytest.raises(GuideError, match="cannot be read"):
        load_guides_from_dirs([tmp_path])


def test_discover_walks_every_connector_folder(tmp_path: Path) -> None:
    _write(tmp_path / "vmware" / "guides", "a.md", _guide_text())
    _write(tmp_path / "package_widget" / "guides", "w.md", _guide_text(guide_id="widget.reset"))
    (tmp_path / "no_guides").mkdir()
    (tmp_path / "loose.py").write_text("")
    assert {g.id for g in discover_connector_guides(tmp_path)} == {
        "vmware.host.safe-evacuate",
        "widget.reset",
    }


def test_shipped_guides_follow_the_contract() -> None:
    discover_connector_guides()


# --- version matching ------------------------------------------------------


def _ranged(versions: str, guide_id: str = "vmware.host.a") -> str:
    return _guide_text(
        guide_id=guide_id, applies_to=f'  - connector: vmware\n    versions: "{versions}"'
    )


@pytest.mark.parametrize(
    ("versions", "detected", "kept"),
    [
        (">=8.0,<10.0", ["8.0.3"], True),
        (">=8.0,<10.0", ["9.0"], True),
        (">=8.0,<10.0", ["10.0"], False),
        (">=8.0,<10.0", ["7.0.3"], False),
        (">=8.0,<10.0", ["7.0", "9.1"], True),
        (">=8.0,<10.0", [None], False),
        (">=8.0,<10.0", [], False),
        (">=8.0,<10.0", ["not-a-version"], False),
        ("*", [None], True),
        ("*", [], True),
        ("*", ["anything"], True),
    ],
)
def test_version_matching(versions: str, detected: list[str | None], kept: bool) -> None:
    guide = parse_guide(_ranged(versions), "g.md")
    assert filter_guides_for_estate([guide], {"vmware"}, {"vmware": detected}) == (
        [guide] if kept else []
    )


def test_guide_for_a_connector_that_is_not_installed_is_dropped() -> None:
    guide = parse_guide(_ranged("*"), "g.md")
    assert filter_guides_for_estate([guide], {"kubernetes"}, {"vmware": ["9.0"]}) == []


def test_cross_connector_guide_needs_every_connector() -> None:
    applies = _ONE_CONNECTOR + '\n  - connector: kubernetes\n    versions: ">=1.28"'
    guide = parse_guide(_guide_text(applies_to=applies), "g.md")
    both = {"vmware": ["9.0"], "kubernetes": ["1.30"]}
    assert filter_guides_for_estate([guide], {"vmware", "kubernetes"}, both) == [guide]
    assert filter_guides_for_estate([guide], {"vmware"}, both) == []
    old_k8s = {"vmware": ["9.0"], "kubernetes": ["1.20"]}
    assert filter_guides_for_estate([guide], {"vmware", "kubernetes"}, old_k8s) == []


def test_two_ranges_for_one_connector_are_alternatives() -> None:
    applies = (
        '  - connector: vmware\n    versions: "<8"\n  - connector: vmware\n    versions: ">=9"'
    )
    guide = parse_guide(_guide_text(applies_to=applies), "g.md")
    assert filter_guides_for_estate([guide], {"vmware"}, {"vmware": ["9.1"]}) == [guide]
    assert filter_guides_for_estate([guide], {"vmware"}, {"vmware": ["8.5"]}) == []


def test_two_tenants_get_answers_from_their_own_estate_only() -> None:
    v8 = parse_guide(_ranged(">=8,<9", "vmware.host.v8"), "a.md")
    v9 = parse_guide(_ranged(">=9,<10", "vmware.host.v9"), "b.md")
    guides = [v8, v9]
    tenant_a = filter_guides_for_estate(guides, {"vmware"}, {"vmware": ["8.0"]})
    tenant_b = filter_guides_for_estate(guides, {"vmware"}, {"vmware": ["9.0"]})
    assert tenant_a == [v8]
    assert tenant_b == [v9]
    assert filter_guides_for_estate(guides, {"vmware"}, {"vmware": ["8.0"]}) == [v8]


# --- op ID check -----------------------------------------------------------

_CATALOG = {"vmware.host.list", "vmware.vm.migrate"}


def test_all_known_op_ids_pass() -> None:
    assert validate_guide_operations([parse_guide(_guide_text(), "g.md")], _CATALOG) == []


def test_stale_op_id_in_operations_is_reported() -> None:
    guide = parse_guide(_guide_text(), "g.md")
    errors = validate_guide_operations([guide], {"vmware.host.list"})
    assert GuideOpError(guide.id, "g.md", "vmware.vm.migrate", "operations") in errors


def test_stale_op_id_in_body_is_reported_once() -> None:
    body = "Run `vmware.host.evacuate` and later `vmware.host.evacuate` again."
    guide = parse_guide(_guide_text(body=body), "g.md")
    assert validate_guide_operations([guide], _CATALOG) == [
        GuideOpError(guide.id, "g.md", "vmware.host.evacuate", "body")
    ]


def test_body_code_spans_that_are_not_op_ids_are_ignored() -> None:
    body = "Edit `config.yaml`, run `kubectl get pods`, see `vmware`, or `os.path`."
    guide = parse_guide(_guide_text(body=body), "g.md")
    assert validate_guide_operations([guide], _CATALOG) == []


def test_empty_catalog_reports_every_op_id() -> None:
    guide = parse_guide(_guide_text(), "g.md")
    errors = validate_guide_operations([guide], set())
    assert {(e.op_id, e.where) for e in errors} == {
        ("vmware.host.list", "operations"),
        ("vmware.vm.migrate", "operations"),
        ("vmware.host.list", "body"),
        ("vmware.vm.migrate", "body"),
    }
