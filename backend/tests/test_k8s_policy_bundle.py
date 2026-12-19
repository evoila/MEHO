# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Checks of the optional Kubernetes policy bundle in ``deploy/k8s-policies/``.

The admission policies (Kyverno and Sigstore Policy Controller) must accept
exactly the signer the security sheet publishes for ``cosign verify``:
issuer ``https://token.actions.githubusercontent.com`` and the release
workflow ``image.yml`` on a release tag. These tests build that signer from
``.github/workflows/security-sheet.yml`` and the sheet template, so a change
on one side fails here until the other side follows.

They also check that the policies fail closed, that the runtime alert files
(Falco and Tetragon) say the same thing, and the small CRD schema converter
CI uses. ``scripts/ci/check_k8s_policies.sh`` checks the files against the
real registry, the Sigstore log and the tools themselves; these tests need
no network.
"""

from __future__ import annotations

import importlib.util
import json
import re
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest
import yaml

# backend/tests/<this> → parents[2] == repo root
_REPO_ROOT = Path(__file__).resolve().parents[2]
_BUNDLE = _REPO_ROOT / "deploy" / "k8s-policies"
_KYVERNO = _BUNDLE / "kyverno" / "verify-meho-image.yaml"
_POLICY_CONTROLLER = _BUNDLE / "policy-controller" / "verify-meho-image.yaml"
_FALCO = _BUNDLE / "falco" / "meho-rules.yaml"
_TETRAGON = _BUNDLE / "tetragon" / "meho-tracing-policy.yaml"
_TEST_PODS = _BUNDLE / "tests" / "pods.yaml"
_KYVERNO_TEST = _BUNDLE / "tests" / "kyverno-test.yaml"
_CHECK_SCRIPT = _REPO_ROOT / "scripts" / "ci" / "check_k8s_policies.sh"
_SHEET_WORKFLOW = _REPO_ROOT / ".github" / "workflows" / "security-sheet.yml"
_SHEET_TEMPLATE = _REPO_ROOT / "docs" / "security" / "security-sheet-template.md"
_IMAGE_WORKFLOW = _REPO_ROOT / ".github" / "workflows" / "image.yml"
_CHART_VALUES = _REPO_ROOT / "deploy" / "charts" / "meho" / "values.yaml"

_REPOSITORY = "evoila/meho"
_IMAGE = f"ghcr.io/{_REPOSITORY}"


def _load(path: Path) -> Any:
    return yaml.safe_load(path.read_text(encoding="utf-8"))


def _load_all(path: Path) -> list[Any]:
    return [doc for doc in yaml.safe_load_all(path.read_text(encoding="utf-8")) if doc]


def _sheet() -> dict[str, str]:
    """The issuer, signer prefix and tag pattern the security sheet uses."""
    workflow = _load(_SHEET_WORKFLOW)
    job = workflow["jobs"]["sheet"]
    issuer = job["env"]["ISSUER"]
    workflows = job["env"]["WORKFLOWS"].replace("${{ github.repository }}", _REPOSITORY)
    text = _SHEET_WORKFLOW.read_text(encoding="utf-8")
    # The sheet checks the image with exactly this identity.
    assert '--certificate-identity "${WORKFLOWS}/image.yml@refs/tags/${TAG}"' in text
    tag = re.search(r'\[\[ ! "\$\{TAG\}" =~ (\S+) \]\]', text)
    assert tag, "security-sheet.yml no longer checks the tag with a pattern"
    return {
        "issuer": issuer,
        "signer_prefix": f"{workflows}/image.yml@refs/tags/",
        "tag_pattern": tag.group(1),
    }


def _expected_subject_regexp() -> str:
    sheet = _sheet()
    tag = sheet["tag_pattern"]
    assert tag.startswith("^") and tag.endswith("$")
    return "^" + re.escape(sheet["signer_prefix"]) + tag[1:-1] + "$"


def _kyverno_identity() -> dict[str, str]:
    policy = _load(_KYVERNO)
    (attestor,) = policy["spec"]["attestors"]
    (identity,) = attestor["cosign"]["keyless"]["identities"]
    return identity


def _policy_controller_identity() -> dict[str, str]:
    policy = _load(_POLICY_CONTROLLER)
    (authority,) = policy["spec"]["authorities"]
    (identity,) = authority["keyless"]["identities"]
    return identity


def _kyverno_image_patterns() -> list[str]:
    """The image pattern in matchImageReferences and in the mehoImages variable."""
    spec = _load(_KYVERNO)["spec"]
    texts = [ref["expression"] for ref in spec["matchImageReferences"]]
    texts += [var["expression"] for var in spec["variables"] if var["name"] == "mehoImages"]
    patterns = [m for text in texts for m in re.findall(r"r'([^']+)'", text)]
    assert len(patterns) == 2, texts
    return patterns


# --- The signer matches the security sheet --------------------------------


def test_sheet_template_publishes_the_same_signer_and_issuer() -> None:
    sheet = _sheet()
    template = _SHEET_TEMPLATE.read_text(encoding="utf-8")
    assert f'--certificate-identity "{sheet["signer_prefix"]}{{{{ tag }}}}"' in template
    assert f"--certificate-oidc-issuer {sheet['issuer']}" in template


@pytest.mark.parametrize("identity", [_kyverno_identity, _policy_controller_identity])
def test_policy_signer_is_the_one_the_sheet_publishes(identity: Any) -> None:
    got = identity()
    assert got == {
        "issuer": _sheet()["issuer"],
        "subjectRegExp": _expected_subject_regexp(),
    }


@pytest.mark.parametrize(
    "subject",
    [
        "https://github.com/evoila/meho/.github/workflows/image.yml@refs/tags/v0.51.1",
        "https://github.com/evoila/meho/.github/workflows/image.yml@refs/tags/v1.0.0-rc.1",
    ],
)
def test_signer_pattern_accepts_a_release(subject: str) -> None:
    assert re.fullmatch(_kyverno_identity()["subjectRegExp"], subject)


@pytest.mark.parametrize(
    "subject",
    [
        # A build of the main branch.
        "https://github.com/evoila/meho/.github/workflows/image.yml@refs/heads/main",
        # A pull request ref.
        "https://github.com/evoila/meho/.github/workflows/image.yml@refs/pull/1/merge",
        # Another workflow of the same repository.
        "https://github.com/evoila/meho/.github/workflows/chart.yml@refs/tags/v0.51.1",
        "https://github.com/evoila/meho/.github/workflows/cli-release.yml@refs/tags/v0.51.1",
        # Another repository, a fork, a look-alike host.
        "https://github.com/evoila/meho-fork/.github/workflows/image.yml@refs/tags/v0.51.1",
        "https://github.com/someone/meho/.github/workflows/image.yml@refs/tags/v0.51.1",
        "https://githubXcom/evoila/meho/.github/workflows/image.yml@refs/tags/v0.51.1",
        "http://github.com/evoila/meho/.github/workflows/image.yml@refs/tags/v0.51.1",
        # A tag that is not a version, or with something after it.
        "https://github.com/evoila/meho/.github/workflows/image.yml@refs/tags/latest",
        "https://github.com/evoila/meho/.github/workflows/image.yml@refs/tags/v0.51",
        "https://github.com/evoila/meho/.github/workflows/image.yml@refs/tags/v0.51.1/x",
        "https://github.com/evoila/meho/.github/workflows/image.yml@refs/tags/v0.51.1\n",
        "prefix https://github.com/evoila/meho/.github/workflows/image.yml@refs/tags/v0.51.1",
        "",
    ],
)
def test_signer_pattern_refuses_everything_else(subject: str) -> None:
    # fullmatch: in Go, as in both policy engines, ``$`` is the end of the
    # text; Python's ``$`` also matches before a last newline.
    assert not re.fullmatch(_kyverno_identity()["subjectRegExp"], subject)


def test_policy_controller_checks_the_attestation_the_release_signs() -> None:
    (authority,) = _load(_POLICY_CONTROLLER)["spec"]["authorities"]
    # image.yml attests the SBOM as spdxjson; its predicate type is this URI.
    assert "--type spdxjson" in _IMAGE_WORKFLOW.read_text(encoding="utf-8")
    assert authority["attestations"] == [
        {"name": "sbom", "predicateType": "https://spdx.dev/Document"}
    ]
    assert authority["signatureFormat"] == "bundle"


# --- The admission policies fail closed -----------------------------------


def test_kyverno_policy_refuses_when_it_cannot_check() -> None:
    spec = _load(_KYVERNO)["spec"]
    assert spec["failurePolicy"] == "Fail"
    assert spec["validationActions"] == ["Deny"]
    assert spec["validationConfigurations"] == {
        "mutateDigest": True,
        "verifyDigest": True,
        "required": True,
    }


def test_kyverno_policy_checks_every_kind_of_container() -> None:
    spec = _load(_KYVERNO)["spec"]
    # kubectl debug adds a container through the pods/ephemeralcontainers
    # subresource; without it a debug container skips the check.
    (rule,) = spec["matchConstraints"]["resourceRules"]
    assert rule["resources"] == ["pods", "pods/ephemeralcontainers"]
    assert rule["operations"] == ["CREATE", "UPDATE"]
    (variable,) = [v for v in spec["variables"] if v["name"] == "mehoImages"]
    for field in ("images.containers", "images.initContainers", "images.ephemeralContainers"):
        assert field in variable["expression"]
    (validation,) = spec["validations"]
    assert validation["expression"].startswith("variables.mehoImages.all(")
    assert "> 0" in validation["expression"]


def test_kyverno_image_pattern_is_the_same_in_both_places() -> None:
    first, second = _kyverno_image_patterns()
    assert first == second


@pytest.mark.parametrize(
    "image",
    [
        f"{_IMAGE}:v0.51.1",
        f"{_IMAGE}@sha256:{'a' * 64}",
        f"{_IMAGE}:v0.51.1@sha256:{'a' * 64}",
        _IMAGE,
        f"GHCR.IO/{_REPOSITORY}:v0.51.1",
        f"ghcr.io:443/{_REPOSITORY}:v0.51.1",
    ],
)
def test_kyverno_image_pattern_covers_every_spelling_of_the_image(image: str) -> None:
    pattern, _ = _kyverno_image_patterns()
    # The policy lower-cases the reference before the match.
    assert re.search(pattern, image.lower())


@pytest.mark.parametrize(
    "image",
    [
        "ghcr.io/evoila/meho-chart:0.51.1",
        "ghcr.io/evoila/mehox:v1",
        "ghcr.io/other/meho:v1",
        "docker.io/evoila/meho:v1",
        "registry.k8s.io/pause:3.10",
        "",
    ],
)
def test_kyverno_image_pattern_leaves_other_images_alone(image: str) -> None:
    pattern, _ = _kyverno_image_patterns()
    assert not re.search(pattern, image.lower())


def test_policy_controller_policy_enforces_tag_and_digest_references() -> None:
    spec = _load(_POLICY_CONTROLLER)["spec"]
    assert spec["mode"] == "enforce"
    assert spec["images"] == [
        {"glob": f"{_IMAGE}:*"},
        {"glob": f"{_IMAGE}@*"},
        {"glob": f"ghcr.io:443/{_REPOSITORY}:*"},
        {"glob": f"ghcr.io:443/{_REPOSITORY}@*"},
    ]


def test_policy_controller_check_covers_port_443() -> None:
    script = _CHECK_SCRIPT.read_text(encoding="utf-8")
    assert '"ghcr.io:443/evoila/meho:${RELEASE##*:} pass"' in script
    assert '"ghcr.io:443/evoila/meho@${MAIN_BUILD#*@} fail"' in script


def test_readme_keeps_policy_controller_no_match_at_deny() -> None:
    readme = " ".join((_BUNDLE / "README.md").read_text(encoding="utf-8").split())
    assert "Keep it at `deny`." in readme
    assert "`no-match-policy` to `warn`" not in readme


# --- The test cases of the CI check ---------------------------------------


def test_every_test_pod_has_one_expected_result() -> None:
    pods = [doc["metadata"]["name"] for doc in _load_all(_TEST_PODS)]
    test = _load(_KYVERNO_TEST)
    expected = [name for result in test["results"] for name in result["resources"]]
    assert sorted(pods) == sorted(expected)
    assert len(set(expected)) == len(expected)
    by_result = {r["result"]: set(r["resources"]) for r in test["results"]}
    assert "meho-release" in by_result["pass"]
    assert "meho-main-build" in by_result["fail"]
    assert "meho-missing-image" in by_result["error"]


def test_ci_check_uses_the_same_images_as_the_test_pods() -> None:
    pod_images = {
        container["image"]
        for doc in _load_all(_TEST_PODS)
        for key in ("containers", "initContainers")
        for container in doc["spec"].get(key, [])
    }
    script = _CHECK_SCRIPT.read_text(encoding="utf-8")
    script_images = re.findall(r"^(?:RELEASE|MAIN_BUILD|MISSING)=(\S+)$", script, re.MULTILINE)
    assert len(script_images) == 3
    for image in script_images:
        assert any(image.split("@")[-1] in pod_image for pod_image in pod_images), image


# --- The runtime alerts say the same in Falco and Tetragon -----------------


def _falco_list(name: str) -> list[str]:
    (entry,) = [e for e in _load(_FALCO) if e.get("list") == name]
    return list(entry["items"])


def _falco_entry(key: str, name: str) -> dict[str, Any]:
    (entry,) = [e for e in _load(_FALCO) if e.get(key) == name]
    return entry


def _tetragon_kprobe(call: str) -> dict[str, Any]:
    (probe,) = [p for p in _load(_TETRAGON)["spec"]["kprobes"] if p["call"] == call]
    return probe


def test_falco_finds_meho_by_its_image() -> None:
    assert _falco_list("meho_images") == [_IMAGE]


def test_falco_rules_only_alert_on_meho_containers() -> None:
    for entry in _load(_FALCO):
        if "rule" in entry:
            assert "meho_container" in entry["condition"], entry["rule"]


def test_tetragon_finds_meho_by_the_label_of_every_meho_image_pod() -> None:
    # The chart puts this label on the backplane and on every Job that runs
    # the MEHO image (test_chart_meho_image_pod_label.py checks that side).
    selector = _load(_TETRAGON)["spec"]["podSelector"]
    assert selector == {
        "matchLabels": {"app.kubernetes.io/part-of": _load(_CHART_VALUES)["nameOverride"]}
    }


def test_tetragon_only_reports() -> None:
    for probe in _load(_TETRAGON)["spec"]["kprobes"]:
        for selector in probe["selectors"]:
            assert selector["matchActions"] == [{"action": "Post"}], probe["call"]


def test_falco_and_tetragon_know_the_same_shells() -> None:
    shells = _falco_list("meho_shell_names")
    (selector,) = _tetragon_kprobe("security_bprm_creds_for_exec")["selectors"]
    (arg,) = selector["matchArgs"]
    assert arg["operator"] == "Postfix"
    assert arg["values"] == [f"/{shell}" for shell in shells]
    for shell in ("sh", "bash", "dash", "busybox"):
        assert shell in shells


def test_falco_and_tetragon_allow_the_same_networks() -> None:
    networks = _falco_list("meho_allowed_egress_networks")
    (selector,) = _tetragon_kprobe("tcp_connect")["selectors"]
    (arg,) = selector["matchArgs"]
    assert arg["operator"] == "NotDAddr"
    assert arg["values"] == networks
    # No public network is allowed by default.
    assert "0.0.0.0/0" not in networks and "::/0" not in networks


def test_falco_and_tetragon_watch_the_same_token_files() -> None:
    falco = _falco_entry("macro", "meho_token_file")["condition"]
    falco_paths = re.findall(r"startswith (\S+?)(?: or|\))", falco)
    token_selector = _tetragon_kprobe("security_file_permission")["selectors"][1]
    assert token_selector["matchArgs"][0]["values"] == falco_paths
    assert token_selector["matchBinaries"] == [
        {"operator": "NotPrefix", "values": ["/usr/local/bin/python3", "/app/.venv/bin/"]}
    ]
    assert "/usr/local/bin/python3" in _falco_entry("macro", "meho_app_process")["condition"]


def test_chart_starts_no_shell_in_the_meho_image() -> None:
    """The shell alert stays quiet in normal use: no chart command is a shell."""
    templates = _REPO_ROOT / "deploy" / "charts" / "meho" / "templates"
    shell_command = re.compile(r"""command:\s*\[?\s*["']?(/bin/)?(sh|bash|dash|ash)["',\s\]]""")
    for path in templates.rglob("*"):
        if path.is_file():
            assert not shell_command.search(path.read_text(encoding="utf-8")), path.name


# --- The CRD schema converter of the CI check ------------------------------


def _converter() -> ModuleType:
    path = _REPO_ROOT / "scripts" / "ci" / "crd_strict_schema.py"
    spec = importlib.util.spec_from_file_location("crd_strict_schema", path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _crd(schema: dict[str, Any]) -> dict[str, Any]:
    return {"spec": {"versions": [{"name": "v1", "schema": {"openAPIV3Schema": schema}}]}}


def test_converter_refuses_unknown_fields_and_keeps_open_objects_open(tmp_path: Path) -> None:
    crd = _crd(
        {
            "type": "object",
            "properties": {
                "spec": {
                    "type": "object",
                    "properties": {
                        "known": {"type": "string"},
                        "free": {
                            "type": "object",
                            "x-kubernetes-preserve-unknown-fields": True,
                            "properties": {},
                        },
                        "map": {"type": "object", "additionalProperties": {"type": "string"}},
                    },
                }
            },
        }
    )
    src, out = tmp_path / "crd.json", tmp_path / "out.json"
    src.write_text(json.dumps(crd))
    assert _converter().main(["x", str(src), "v1", str(out)]) == 0
    schema = json.loads(out.read_text())
    spec = schema["properties"]["spec"]
    assert schema["additionalProperties"] is False
    assert spec["additionalProperties"] is False
    assert "additionalProperties" not in spec["properties"]["free"]
    assert spec["properties"]["map"]["additionalProperties"] == {"type": "string"}
    # Every object has these at the top, also when the CRD does not list them.
    assert {"apiVersion", "kind", "metadata"} <= set(schema["properties"])


@pytest.mark.parametrize(
    "crd",
    [
        {},
        {"spec": {"versions": []}},
        {"spec": {"versions": [{"name": "v2", "schema": {"openAPIV3Schema": {}}}]}},
        {"spec": {"versions": [{"name": "v1"}]}},
        {"spec": {"versions": [{"name": "v1", "schema": {"openAPIV3Schema": "not an object"}}]}},
    ],
)
def test_converter_stops_when_the_version_has_no_schema(
    crd: dict[str, Any], tmp_path: Path
) -> None:
    src, out = tmp_path / "crd.json", tmp_path / "out.json"
    src.write_text(json.dumps(crd))
    with pytest.raises(SystemExit):
        _converter().main(["x", str(src), "v1", str(out)])
    assert not out.exists()


def test_converter_needs_three_arguments() -> None:
    assert _converter().main(["x", "only-one"]) == 2
