# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Every example values file of the repo renders the chart as our docs use it.

A reader copies an example file, fills in the values the file asks for, and
runs ``helm install``. This test does the same with ``helm template``, for
every file in ``deploy/values-examples/`` and for the values of the Linux
server install. So a recipe that cannot even render fails the build.

The test fills in only the answers a reader gives: a key the file leaves
out, leaves empty, or marks with ``<REPLACE: ...>``. Inside a longer text it
replaces only the marked part and keeps the rest. It never changes a value
the file sets, so it cannot hide a broken file. A new example file without
an entry in ``_ANSWERS`` fails the test.

Needs ``helm``: without it the render test fails, it does not skip.
"""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest
import yaml

_REPO = Path(__file__).resolve().parents[2]
_CHART_DIR = _REPO / "deploy" / "charts" / "meho"
_EXAMPLES_DIR = _REPO / "deploy" / "values-examples"
_SINGLE_NODE = _REPO / "deploy" / "linux-server" / "values-single-node.yaml"

# Test answers. Not real hosts or secrets.
_TAG = {"image.tag": "test"}
_TENANT = {"coreKeycloak.firstTenantId": "00000000-0000-4000-8000-000000000001"}
_BUILT_IN_HOST = {
    "ingress.host": "meho.example.com",
    "coreKeycloak.hostname": "meho.example.com",
}

# File (relative to the repo) -> the answers a reader gives for it. For a
# ``<REPLACE: ...>`` inside a longer text, the answer replaces only that part.
_ANSWERS: dict[str, dict[str, str]] = {
    "deploy/values-examples/values-bring-your-own-fixture.yaml": {},
    "deploy/values-examples/values-example-lab.yaml": {
        **_TAG,
        "keycloak.issuer": "meho",
        "keycloakAdmin.url": "meho",
        "networkPolicy.postgresCIDR": "10.0.1.0/24",
        "networkPolicy.vaultCIDR": "10.0.2.0/24",
        "networkPolicy.keycloakCIDR": "10.0.3.0/24",
    },
    "deploy/values-examples/values-gsm-example.yaml": {},
    "deploy/values-examples/values-gsm-wif-example.yaml": {},
    "deploy/values-examples/values-k3s.yaml": {**_TAG, **_BUILT_IN_HOST, **_TENANT},
    "deploy/values-examples/values-kind.yaml": {**_TAG, **_TENANT},
    "deploy/values-examples/values-openshift.yaml": {**_TAG, **_BUILT_IN_HOST, **_TENANT},
    "deploy/values-examples/values-vks.yaml": {**_TAG, **_BUILT_IN_HOST, **_TENANT},
    "deploy/linux-server/values-single-node.yaml": {
        **_TAG,
        **_BUILT_IN_HOST,
        **_TENANT,
        "networkPolicy.postgresCIDR": "10.42.0.0/16",
        "networkPolicy.vaultCIDR": "10.42.0.0/16",
    },
}


def _helm() -> str:
    helm = shutil.which("helm")
    if helm is None:
        pytest.fail("helm is not installed; this render test needs it")
    return helm


def _example_files() -> list[str]:
    files = [p.relative_to(_REPO).as_posix() for p in sorted(_EXAMPLES_DIR.glob("*.yaml"))]
    return [*files, _SINGLE_NODE.relative_to(_REPO).as_posix()]


def _lookup(values: dict[str, Any], dotted: str) -> Any:
    node: Any = values
    for part in dotted.split("."):
        if not isinstance(node, dict) or part not in node:
            return None
        node = node[part]
    return node


def _is_reader_answer(value: Any) -> bool:
    """True when the file leaves the key to the reader."""
    return value is None or value == "" or (isinstance(value, str) and "<REPLACE" in value)


def _fill(value: Any, answer: str) -> str:
    """The value a reader writes: each ``<REPLACE: ...>`` part becomes the answer."""
    if not (isinstance(value, str) and "<REPLACE" in value):
        return answer
    out, rest = "", value
    while (start := rest.find("<REPLACE")) != -1:
        depth, end = 0, start
        for end in range(start, len(rest)):
            depth += {"<": 1, ">": -1}.get(rest[end], 0)
            if depth == 0:
                break
        out, rest = out + rest[:start] + answer, rest[end + 1 :]
    return out + rest


def test_fill_keeps_the_text_around_the_placeholder() -> None:
    assert _fill("https://x/realms/<REPLACE: realm-name>", "meho") == "https://x/realms/meho"
    assert _fill("<REPLACE: sha-<40-char-git-sha> or v0.1.0>", "test") == "test"
    assert _fill(None, "test") == "test"


def test_every_example_file_has_answers() -> None:
    assert sorted(_ANSWERS) == sorted(_example_files())


@pytest.mark.parametrize("relative", sorted(_ANSWERS))
def test_answers_fill_only_what_the_file_leaves_open(relative: str) -> None:
    values = yaml.safe_load((_REPO / relative).read_text()) or {}
    overridden = {
        key: _lookup(values, key)
        for key in _ANSWERS[relative]
        if not _is_reader_answer(_lookup(values, key))
    }
    assert overridden == {}, f"{relative}: the test must not change values the file sets"


@pytest.mark.parametrize("relative", sorted(_ANSWERS))
def test_example_file_renders(relative: str) -> None:
    command = [_helm(), "template", "meho", str(_CHART_DIR), "--namespace", "meho"]
    command += ["-f", str(_REPO / relative)]
    values = yaml.safe_load((_REPO / relative).read_text()) or {}
    for key, answer in _ANSWERS[relative].items():
        command += ["--set-string", f"{key}={_fill(_lookup(values, key), answer)}"]
    result = subprocess.run(command, capture_output=True, text=True, check=False)
    assert result.returncode == 0, f"{relative} does not render:\n{result.stderr}"
    kinds = {doc["kind"] for doc in yaml.safe_load_all(result.stdout) if doc}
    assert "Deployment" in kinds


def test_laptop_page_writes_the_kind_values_file() -> None:
    """The laptop page writes values-kind.yaml inline; it must equal the file."""
    page = (_REPO / "docs-site" / "install" / "try-on-laptop.md").read_text()
    start = "cat > values-kind.yaml <<'EOF'\n"
    block = page.split(start, 1)[1].split("\nEOF\n", 1)[0]
    kind_file = _EXAMPLES_DIR / "values-kind.yaml"
    assert yaml.safe_load(block) == yaml.safe_load(kind_file.read_text())
