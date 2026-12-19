# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The unit test files that run on a light runner, not in the six unit shards.

Many unit test files only read CI workflow files, the Helm chart or the
docs. They import no product code. They do not need the heavy runners of
the six unit shards. CI runs them in the job ``python-light-tests`` of
``.github/workflows/ci.yml``, on a GitHub-hosted runner, and leaves them out
of the six shards.

The rule for the light set: a file that ``scan()`` in
``tests/_outside_backend_tests.py`` finds, that imports no ``meho_backplane``
module and no container library (``testcontainers``, ``docker``), directly
or through a module it imports from ``tests/`` or ``scripts/`` (and the
modules those import, and so on). So the light job needs no test image. The
rule is a fixed scan of the source. It does not use the test map, because
the map changes from night to night.

``test_light_tests.py`` keeps the list correct: it fails when ``scan()`` and
``LIGHT_TESTS`` differ, and when the six shards plus the light set do not
hold every unit test file exactly once.

CI usage, from ``backend/``::

    uv run python tests/_light_tests.py              # the light set, one path per line
    ... | uv run python tests/_light_tests.py --exclude   # drop the light set from a list

This is CI tooling, not a test (the leading underscore keeps pytest from
collecting it).
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

TESTS_DIR = Path(__file__).resolve().parent

# Paths are relative to backend/, sorted.
LIGHT_TESTS: tuple[str, ...] = (
    "tests/cross/test_light_tests.py",
    "tests/cross/test_people_behind_docs.py",
    "tests/retrieval_eval/test_ci_run_eval_gate.py",
    "tests/test_chart_approval_handoff.py",
    "tests/test_chart_bring_your_own_render.py",
    "tests/test_chart_broadcast_hardening.py",
    "tests/test_chart_core_keycloak_own_postgres.py",
    "tests/test_chart_core_openbao.py",
    "tests/test_chart_core_postgres.py",
    "tests/test_chart_core_wiring.py",
    "tests/test_chart_dispatch_limits.py",
    "tests/test_chart_example_values_render.py",
    "tests/test_chart_image_digest_pin.py",
    "tests/test_chart_image_registry.py",
    "tests/test_chart_ingress_traefik_entrypoint.py",
    "tests/test_chart_k3s.py",
    "tests/test_chart_mcp_resource_uri.py",
    "tests/test_chart_meho_image_pod_label.py",
    "tests/test_chart_migrate_init_container.py",
    "tests/test_chart_migrate_job_no_sa.py",
    "tests/test_chart_network_policy_extra_egress.py",
    "tests/test_chart_observability_scrape.py",
    "tests/test_chart_openai_endpoint.py",
    "tests/test_chart_progress_deadline.py",
    "tests/test_chart_removed_keys.py",
    "tests/test_chart_result_cache.py",
    "tests/test_chart_safe_updates.py",
    "tests/test_chart_session_store_values.py",
    "tests/test_chart_stored_answers_keep_time.py",
    "tests/test_chart_update_strategy_job.py",
    "tests/test_chart_vault_addr_optional.py",
    "tests/test_check_install_secrets.py",
    "tests/test_check_tested_live_claims.py",
    "tests/test_ci_apt_install.py",
    "tests/test_ci_backend_python_skip.py",
    "tests/test_ci_check_advisory_ledger.py",
    "tests/test_ci_check_chart_namespace_scope.py",
    "tests/test_ci_check_connector_kit_release.py",
    "tests/test_ci_check_contract_compat.py",
    "tests/test_ci_check_plugin_version.py",
    "tests/test_ci_check_private_names.py",
    "tests/test_ci_check_release_body_paths.py",
    "tests/test_ci_compat_gates_job.py",
    "tests/test_ci_curl_retry.py",
    "tests/test_ci_cve_triage.py",
    "tests/test_ci_dockerhub_login_soft_fail.py",
    "tests/test_ci_docs_deploy.py",
    "tests/test_ci_fork_runner_isolation.py",
    "tests/test_ci_helm_golden.py",
    "tests/test_ci_image_tool_downloads.py",
    "tests/test_ci_install_node_step.py",
    "tests/test_ci_install_php_cli_step.py",
    "tests/test_ci_main_push.py",
    "tests/test_ci_measure_test_map.py",
    "tests/test_ci_merge_queue_cleanup.py",
    "tests/test_ci_nightly_heavy_cap.py",
    "tests/test_ci_pr_hosted_unit_shards.py",
    "tests/test_ci_pr_smoke_off.py",
    "tests/test_ci_queue_light_hosted.py",
    "tests/test_ci_redaction_compare_summary_only.py",
    "tests/test_ci_repo_secrets.py",
    "tests/test_ci_runner_allow_list.py",
    "tests/test_ci_runner_site_extra_shards.py",
    "tests/test_ci_second_runner_site.py",
    "tests/test_ci_security_weekly_issue.py",
    "tests/test_ci_semgrep_scan_limits.py",
    "tests/test_ci_spec_shelf_lists.py",
    "tests/test_ci_supply_chain_pins.py",
    "tests/test_ci_third_runner_site.py",
    "tests/test_ci_upgrade_release_lookup.py",
    "tests/test_consumer_doc_tool_names.py",
    "tests/test_consumer_routing_render.py",
    "tests/test_core_keycloak_realm.py",
    "tests/test_k8s_policy_bundle.py",
    "tests/test_level_exceptions_judge.py",
    "tests/test_oss_hunt_harness.py",
    "tests/test_policy_plan_tables.py",
    "tests/test_policy_switch_texts.py",
    "tests/test_release_security_sheet.py",
    "tests/test_shared_lists_only_shrink.py",
    "tests/test_skip_limit_check.py",
    "tests/test_soak_harness_driver.py",
    "tests/test_soak_harness_host_detach_from_vds.py",
    "tests/test_unit_test_map.py",
    "tests/test_upgrade_rows.py",
    "tests/test_vcf_api_contract_manifest.py",
)

# Product code, or a library that starts test containers.
_HEAVY_NAMES = frozenset({"meho_backplane", "testcontainers", "docker"})
# One import statement: `from x import (...)` over several lines, or one line.
_IMPORT = re.compile(
    r"^\s*(?:from\s+\S+\s+import\s+\([^)]*\)|(?:from|import)\s[^\n]*)", re.MULTILINE
)


def _import_name(path: Path) -> str:
    """The name an import line uses for ``path``: the folder name for a package."""
    return path.parent.name if path.name == "__init__.py" else path.stem


def _imported_words(source: str) -> set[str]:
    """Every word on the import lines of ``source``: module and package names."""
    return {word for statement in _IMPORT.findall(source) for word in re.findall(r"\w+", statement)}


def _heavy_modules(backend_dir: Path) -> set[Path]:
    """Every module in ``tests/`` or ``scripts/`` that reaches a heavy import."""
    words: dict[Path, set[str]] = {}
    found: set[Path] = set()
    for folder in (backend_dir / "tests", backend_dir / "scripts"):
        for path in folder.rglob("*.py"):
            source = path.read_text(encoding="utf-8")
            words[path] = _imported_words(source)
            if words[path] & _HEAVY_NAMES:
                found.add(path)
    grew = True
    while grew:
        names = {_import_name(path) for path in found}
        more = {path for path, used in words.items() if path not in found and used & names}
        found |= more
        grew = bool(more)
    return found


def scan(tests_dir: Path = TESTS_DIR) -> set[str]:
    """Return the light test files, relative to ``backend/``."""
    from tests._outside_backend_tests import scan as outside_scan

    backend_dir = tests_dir.parent
    heavy = _heavy_modules(backend_dir)
    return {name for name in outside_scan(tests_dir) if backend_dir / name not in heavy}


def exclude(lines: list[str]) -> list[str]:
    """Return ``lines`` without the light test files, in the same order."""
    light = set(LIGHT_TESTS)
    return [line for line in lines if line not in light]


def _main(argv: list[str]) -> int:
    if not LIGHT_TESTS:
        print("the light test list is empty", file=sys.stderr)
        return 1
    if argv == ["--exclude"]:
        kept = exclude([line.strip() for line in sys.stdin if line.strip()])
        print("\n".join(kept))
        return 0
    if argv:
        print("usage: _light_tests.py [--exclude]", file=sys.stderr)
        return 2
    print("\n".join(LIGHT_TESTS))
    return 0


if __name__ == "__main__":
    sys.exit(_main(sys.argv[1:]))
