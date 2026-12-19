# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Pick a short unit test run for a pull request that changes one connector.

A pull request that changes only one connector folder does not need the
whole unit suite. CI then runs one job with the tests that can break:

* the tests of that connector, and of every connector that imports it;
* a fixed contract set (:data:`CONTRACT_TESTS`): registry, catalog,
  operation contract and app start tests that look at every connector,
  and tests that scan the source of every connector or all docs.

The merge queue and pushes to ``main`` always run the whole suite, so a
test this tool leaves out still runs before the change lands on ``main``.

Two commands:

``detect``
    Reads the changed files of a pull request (one path per line, relative
    to the repository root) on stdin. Prints the connector name when the
    short run is safe, or nothing. It fails closed: anything it does not
    recognise gives an empty answer, which means the full run. Used by the
    ``changes`` job in ``.github/workflows/ci.yml``. Needs only the Python
    standard library, because that job does not install the project.

``select --connector NAME``
    Reads the unit test files (relative to ``backend/``) on stdin, the same
    list the shard split gets. Prints the test files of the short run. Used
    by the ``python-unit-shard`` job when ``detect`` found a connector.

The short run is safe only when:

* every changed file that is not ``.md`` is in one folder
  ``backend/src/meho_backplane/connectors/<name>/``, or is a test file of
  that connector (``backend/tests/test_connectors_<name>_*.py``,
  ``backend/tests/test_connectors_<name>.py``,
  ``backend/tests/_<name>_fixtures.py``);
* the folder is a connector: not ``_shared`` or another folder that starts
  with ``_``, and not one of :data:`NOT_CONNECTORS`;
* no code outside the connector folders imports the connector, directly or
  through another connector that imports it. Such code is shared by many
  tests, so only the full run can check it;
* no ``conftest.py`` of the unit tests names the connector.

"Imports" means an ``import`` statement (absolute or relative) or the
dotted name ``meho_backplane.connectors.<name>`` anywhere in the file, for
example in a ``mock.patch`` target string.

Test folders. ``CONTRACT_TESTS`` live in ``tests/cross/``. A connector
can have its own test folder ``tests/connectors/<name>/``.
:func:`folder_problems` lists what breaks the rules of these folders;
``tests/test_unit_connector_select.py`` fails on any problem.

This is CI tooling, not a test (the leading underscore keeps pytest from
collecting it). Its tests are in ``tests/test_unit_connector_select.py``.
"""

from __future__ import annotations

import argparse
import ast
import re
import sys
from collections.abc import Iterable
from pathlib import Path, PurePosixPath

CONNECTORS_PACKAGE = "meho_backplane.connectors"
SRC_CONNECTORS = "backend/src/meho_backplane/connectors"

# Folders under connectors/ that are shared code, not a connector.
NOT_CONNECTORS = frozenset({"adapters", "profiles"})

# Test files that look at every connector at once. A change to one
# connector can break them without touching the connector's own tests.
CONTRACT_TESTS: tuple[str, ...] = (
    # The app starts and imports every connector folder.
    "tests/cross/test_app_starts.py",
    # Connector registry, old and new tables.
    "tests/cross/test_connectors_registry.py",
    "tests/cross/test_connectors_registry_v2.py",
    # The start-up check of the connector folders.
    "tests/cross/test_connector_packages.py",
    # The connector catalog and how ingest uses it.
    "tests/cross/test_operations_ingest_catalog.py",
    "tests/cross/test_api_v1_connectors_ingest.py",
    # Every typed operation: registration, contract rules, metadata.
    "tests/cross/test_operations_typed_register.py",
    "tests/cross/test_operation_contracts.py",
    "tests/cross/test_typed_connectors_metadata.py",
    "tests/cross/test_destructive_builder_conformance.py",
    "tests/cross/test_credential_write_preview_conformance.py",
    "tests/cross/test_credential_ops_own_approval.py",
    "tests/cross/test_blast_radius_preview_marks.py",
    "tests/cross/test_operations_jsonflux_conformance.py",
    "tests/cross/test_broadcast_classifier_coverage.py",
    # The checked-in table of class, risk level and approval of every typed operation.
    "tests/cross/test_approval_table_snapshot.py",
    # Every text of every typed operation and group, read against its declared facts.
    "tests/cross/test_op_texts_match_declared_attributes.py",
    # Every typed operation in the flight recorder.
    "tests/cross/test_flight_recorder_typed_spans.py",
    "tests/cross/test_flight_recorder_secret_field_guard.py",
    # Generated reference docs, maturity labels and the MCP tool list.
    "tests/cross/test_reference_docs_drift.py",
    "tests/cross/test_maturity_surface_drift.py",
    "tests/cross/test_mcp_surface_conformance.py",
    # The target product list in the OpenAPI document.
    "tests/cross/test_openapi_target_product_enum.py",
    # Read-back hints in every connector file and every docs page.
    "tests/cross/test_connectors_no_phantom_readback_tool.py",
    # Broadcast publish calls anywhere in the package.
    "tests/cross/test_broadcast_agent_intent_cutover.py",
    # Audit row calls anywhere in the package.
    "tests/cross/test_audit_event_class.py",
    "tests/cross/test_audit_wrapper_cutover.py",
    # The test mode mark of audit rows, for every file in the package.
    "tests/cross/test_audit_test_mode_mark.py",
    # One class name that must exist only once in the package.
    "tests/cross/test_gateway_assignment_api.py",
    # ``sudo`` command lines in every connector folder.
    "tests/cross/test_connectors_sudo_argv_gate.py",
    # Imports of a leaving VMware folder, read from every module in the package.
    "tests/cross/test_split_ready_imports.py",
    # Error types that show their own message, read from every module in the package.
    "tests/cross/test_operations_own_message_of_secret_op.py",
    # Class reads from the op id alone, found in every module in the package.
    "tests/cross/test_op_class_readers.py",
    # Direct requests that are not a read, read from every connector module.
    "tests/cross/test_connectors_direct_requests_named.py",
    # Error texts that read a raw answer body, read from every connector module.
    "tests/cross/test_connector_error_secret_hiding.py",
    # Every function in the package that writes an approval decision.
    "tests/cross/test_people_behind_doors_guard.py",
    # Every call in the package that asks the gateway for a run command.
    "tests/cross/test_gateway_mint_callers_name_the_approval.py",
    # Every guide and codebase docs page.
    "tests/cross/test_people_behind_docs.py",
    # Clean-ups that skip the block check, read from every module in the package.
    "tests/cross/test_principal_block_cleanup_guard.py",
    # Sets of credential class names, read from every module in the package.
    "tests/cross/test_op_classes.py",
    # Every login that the package's own code builds, also in connector folders.
    "tests/cross/test_in_code_logins_have_a_kind.py",
    # Every place in the package that sets the platform admin fact on a login.
    "tests/cross/test_platform_admin_fact_set_for_a_person_only.py",
    # Names of removed install variables, read from every file in the package.
    "tests/cross/test_removed_variables.py",
    # Guard against re-introducing removed legacy policy modules anywhere in the package.
    "tests/cross/test_no_dead_policy_module.py",
    # The name of the removed agent grant setting, read from every file in the package.
    "tests/cross/test_agent_grant_setting_is_gone.py",
    # Imports of the new policy model, read from every module in the package.
    "tests/cross/test_policy_approvals_part.py",
    # Calls of the level code, read from every module in the package.
    "tests/cross/test_policy_level_callers.py",
    # Core inserts into the audit table, read from every module in the package.
    "tests/cross/test_audit_rows_are_orm_objects.py",
    # Kubeconfig loader calls of the Kubernetes library, read from every module in the package.
    "tests/cross/test_k8s_kubeconfig_loader_one_place.py",
    # Log calls that hold a web address, read from every module in the package.
    "tests/cross/test_log_lines_hold_scheme_and_host.py",
    # Test mode words in the approval paths, read from every module in the package.
    "tests/cross/test_yolo_mode.py",
    # The import lines of every module in tests/ and scripts/ (the light test list).
    "tests/cross/test_light_tests.py",
    # The requests that every declared read of an HTTP connector sends.
    "tests/cross/test_declared_reads_send_no_change.py",
    # Who may get secret values back, read from every module in the package.
    "tests/cross/test_reveal_console_only_source.py",
    # Texts about ``reveal_secret``, read from every module in the package.
    "tests/cross/test_reveal_secret_texts.py",
    # Topology populators, declarative rules and the fail-closed discovery guard.
    "tests/cross/test_topology_populator_and_rule_guards.py",
    # Places that let a call go ahead under an approval, read from every module in the package.
    "tests/cross/test_go_ahead_under_an_approval.py",
    # The approve rule and the policy part read from every module in the package.
    "tests/cross/test_policy_part_not_readable.py",
    # Every REST route of the app, called as a paired add-on.
    "tests/cross/test_addon_routes_guard.py",
    # Reads of the target table, read from every module in the package.
    "tests/cross/test_target_lookups_use_the_caller_view.py",
    # Test files that call the target resolver, read from every test file.
    "tests/cross/test_target_view_test_default.py",
    # Reads of the role group of a caller, read from every module in the package.
    "tests/cross/test_role_checks_read_the_helper.py",
    # Writers of audit rows and their audit query statement, read from every module in the package.
    "tests/cross/test_audit_query_statement.py",
    # Every route of the app declares its sign-in, rights and human-only checks.
    "tests/cross/test_route_rights_declared.py",
    # Plain fields and no-secret marks of every connector, against a reviewed list.
    "tests/cross/test_redaction_exceptions_reviewed.py",
    # Cache keys of every connector class name the tenant.
    "tests/cross/test_connector_cache_keys_tenant_scoped.py",
    # The db/models package: names, sibling imports and the one metadata.
    "tests/cross/test_db_models_package.py",
)

_DOTTED = re.compile(r"\bmeho_backplane(?:\.[A-Za-z0-9_]+)+")


def connector_names(src_connectors: Path) -> frozenset[str]:
    """Return the connector folder names under ``src_connectors``."""
    return frozenset(
        path.name
        for path in src_connectors.iterdir()
        if path.is_dir()
        and (path / "__init__.py").is_file()
        and not path.name.startswith("_")
        and path.name not in NOT_CONNECTORS
    )


def imported_names(text: str, module: str | None) -> set[str] | None:
    """Return the dotted module names that the Python source ``text`` uses.

    A name is used when an ``import`` statement (absolute or relative) names
    it, or when the dotted name ``meho_backplane.<...>`` appears anywhere in
    the text, for example in a ``mock.patch`` target string. For
    ``from a.b import c`` both ``a.b`` and ``a.b.c`` count, because ``c`` may
    be a module.

    ``module`` is the dotted name of the file (``a.b.c`` for ``a/b/c.py``,
    ``a.b.__init__`` for ``a/b/__init__.py``). It resolves relative imports.
    Pass ``None`` for a file outside a package; its relative imports are
    then skipped. Returns ``None`` when Python cannot parse the text.
    """
    found = set(_DOTTED.findall(text))
    try:
        tree = ast.parse(text)
    except SyntaxError:
        return None
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            found.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            base = _resolve_from(node, module)
            if base is None:
                continue
            found.add(base)
            found.update(f"{base}.{alias.name}" for alias in node.names)
    return found


def referenced_connectors(text: str, module: str | None, names: frozenset[str]) -> set[str]:
    """Return the connectors in ``names`` that the Python source ``text`` uses.

    ``module`` works as in :func:`imported_names`.
    """
    used = imported_names(text, module)
    if used is None:
        # A file Python cannot parse: treat it as using every connector, so
        # the caller falls back to the full run.
        return set(names)
    return _connectors_in(used, names)


def _connectors_in(used: Iterable[str], names: frozenset[str]) -> set[str]:
    found: set[str] = set()
    for target in used:
        parts = target.split(".")
        if parts[:2] == ["meho_backplane", "connectors"] and len(parts) > 2 and parts[2] in names:
            found.add(parts[2])
    return found


def _resolve_from(node: ast.ImportFrom, module: str | None) -> str | None:
    if node.level == 0:
        return node.module
    if module is None:
        return None
    package = module.split(".")
    # ``module`` of an ``__init__.py`` is the package itself; for any other
    # file the package is the parent. The caller passes ``a.b.__init__`` for
    # ``a/b/__init__.py`` so both cases drop exactly one part here.
    base = package[: len(package) - node.level]
    if len(base) < 1:
        return None
    if node.module:
        base = [*base, *node.module.split(".")]
    return ".".join(base)


def _src_owner(path: PurePosixPath, names: frozenset[str]) -> str | None:
    """Return the connector folder ``path`` lives in, or ``None`` for core code."""
    parts = path.parts
    if parts[:2] == ("meho_backplane", "connectors") and len(parts) > 3 and parts[2] in names:
        return parts[2]
    return None


def importers_by_connector(src_root: Path, names: frozenset[str]) -> dict[str, set[str | None]]:
    """Map each connector to the owners of the source files that use it.

    ``src_root`` is ``backend/src``. An owner is a connector name, or
    ``None`` for code outside the connector folders. A file never counts
    as an importer of its own connector.
    """
    result: dict[str, set[str | None]] = {name: set() for name in names}
    for path in sorted(src_root.rglob("*.py")):
        rel = PurePosixPath(path.relative_to(src_root).as_posix())
        module = ".".join(rel.with_suffix("").parts)
        owner = _src_owner(rel, names)
        for used in referenced_connectors(path.read_text(encoding="utf-8"), module, names):
            if used != owner:
                result[used].add(owner)
    return result


def connector_closure(name: str, importers: dict[str, set[str | None]]) -> frozenset[str] | None:
    """Return ``name`` plus every connector that imports it, directly or not.

    Returns ``None`` when code outside the connector folders imports any of
    them: then only the full run is safe.
    """
    seen = {name}
    todo = [name]
    while todo:
        current = todo.pop()
        for owner in importers.get(current, set()):
            if owner is None:
                return None
            if owner not in seen:
                seen.add(owner)
                todo.append(owner)
    return frozenset(seen)


def _test_owner(filename: str, names: frozenset[str]) -> str | None:
    """Return the connector a test file name belongs to (longest name wins)."""
    owners = [
        name
        for name in names
        if filename in (f"test_connectors_{name}.py", f"_{name}_fixtures.py")
        or (filename.startswith(f"test_connectors_{name}_") and filename.endswith(".py"))
    ]
    return max(owners, key=len) if owners else None


def detect(changed: Iterable[str], repo_root: Path) -> str:
    """Return the connector name when the short run is safe, else ``""``."""
    src_connectors = repo_root / SRC_CONNECTORS
    if not src_connectors.is_dir():
        return ""
    names = connector_names(src_connectors)
    src_hits: set[str] = set()
    test_hits: set[str] = set()
    paths = [line.strip() for line in changed if line.strip()]
    for path in paths:
        if path.endswith(".md"):
            continue
        pure = PurePosixPath(path)
        parts = pure.parts
        if path.startswith(f"{SRC_CONNECTORS}/") and len(parts) > 5:
            src_hits.add(parts[4])
        elif len(parts) == 3 and parts[:2] == ("backend", "tests"):
            owner = _test_owner(parts[2], names)
            if owner is None:
                return ""
            test_hits.add(owner)
        else:
            return ""
    if len(src_hits) != 1:
        return ""
    name = next(iter(src_hits))
    if name not in names or test_hits - {name}:
        return ""
    importers = importers_by_connector(repo_root / "backend" / "src", names)
    closure = connector_closure(name, importers)
    if closure is None:
        return ""
    tests_root = repo_root / "backend" / "tests"
    for conftest in sorted(tests_root.rglob("conftest.py")):
        if "integration" in conftest.relative_to(tests_root).parts[:1]:
            continue
        used = referenced_connectors(conftest.read_text(encoding="utf-8"), None, names)
        if used & closure:
            return ""
    return name


def select(connector: str, candidates: Iterable[str], backend_root: Path) -> list[str]:
    """Return the test files of the short run for ``connector``.

    ``candidates`` are test file paths relative to ``backend_root``. Raises
    ``ValueError`` when the short run is not safe for ``connector`` or a
    contract test file is missing: the CI job must then fail, not pass with
    too few tests.
    """
    src_connectors = backend_root / "src" / "meho_backplane" / "connectors"
    names = connector_names(src_connectors)
    if connector not in names:
        raise ValueError(f"{connector!r} is not a connector folder")
    closure = connector_closure(connector, importers_by_connector(backend_root / "src", names))
    if closure is None:
        raise ValueError(f"code outside the connector folders imports {connector!r}")
    files = sorted({line.strip() for line in candidates if line.strip()})
    missing = [name for name in CONTRACT_TESTS if name not in files]
    if missing:
        raise ValueError(f"contract test files not found: {', '.join(missing)}")

    # Helper modules (not test files) that use one of the connectors. A test
    # that imports such a helper is selected too.
    tests_root = backend_root / "tests"
    helpers = {
        path.stem
        for path in tests_root.rglob("*.py")
        if not path.name.startswith("test_")
        and path.name != "conftest.py"
        and "integration" not in path.relative_to(tests_root).parts[:1]
        and referenced_connectors(path.read_text(encoding="utf-8"), None, names) & closure
    }
    helper_pattern = (
        re.compile(r"\b(" + "|".join(re.escape(stem) for stem in sorted(helpers)) + r")\b")
        if helpers
        else None
    )

    selected = set(CONTRACT_TESTS)
    for name in files:
        if _test_owner(PurePosixPath(name).name, names) in closure:
            selected.add(name)
            continue
        text = (backend_root / name).read_text(encoding="utf-8")
        uses_helper = helper_pattern is not None and helper_pattern.search(text) is not None
        if uses_helper or referenced_connectors(text, None, names) & closure:
            selected.add(name)
    return sorted(selected)


def _module_of(path: Path, backend_root: Path) -> str:
    return ".".join(path.relative_to(backend_root).with_suffix("").parts)


def helper_connectors(backend_root: Path, names: frozenset[str]) -> dict[str, set[str]]:
    """Map each test helper module to the connectors it uses.

    A helper is a Python file under ``tests/`` that is not a test file, not a
    ``conftest.py`` and not in ``tests/integration/``. The key is its dotted
    module name (``tests._beta_fixtures``; a package's ``__init__.py`` is
    the package name). A helper that imports another helper uses that
    helper's connectors too.
    """
    tests_root = backend_root / "tests"
    used_by: dict[str, set[str] | None] = {}
    for path in tests_root.rglob("*.py"):
        rel = path.relative_to(tests_root)
        if (
            path.name.startswith("test_")
            or path.name == "conftest.py"
            or rel.parts[:1] == ("integration",)
            or "__pycache__" in rel.parts
        ):
            continue
        module = _module_of(path, backend_root)
        key = module.removesuffix(".__init__")
        used_by[key] = imported_names(path.read_text(encoding="utf-8"), module)
    result = {
        key: set(names) if used is None else _connectors_in(used, names)
        for key, used in used_by.items()
    }
    changed = True
    while changed:
        changed = False
        for key, used in used_by.items():
            for other in (used or set()) & result.keys():
                if not result[other] <= result[key]:
                    result[key] |= result[other]
                    changed = True
    return result


def folder_problems(backend_root: Path) -> list[str]:
    """Return what breaks the rules of the test folders, one text per problem.

    The rules:

    * ``tests/cross/`` and ``tests/connectors/`` have an ``__init__.py``;
    * every ``CONTRACT_TESTS`` file is in ``tests/cross/``, and every test
      file in ``tests/cross/`` is in ``CONTRACT_TESTS``: the one-connector
      run runs exactly that list;
    * each folder ``tests/connectors/<name>/`` is named after a connector
      and has an ``__init__.py``;
    * no code outside the connector folders uses a connector that has a
      test folder, directly or through another connector that uses it;
    * a Python file in ``tests/connectors/<a>/`` uses no other connector
      than ``a``, also not through a test helper it imports
      (:func:`helper_connectors`). A test that uses two or more connectors goes in
      ``tests/cross/``, and so does a test that walks the source tree
      (``test_every_tree_walking_test_is_in_the_contract_set`` checks that).
    """
    tests_root = backend_root / "tests"
    problems = [
        f"{name} is not in tests/cross/"
        for name in CONTRACT_TESTS
        if not name.startswith("tests/cross/")
    ]
    if (tests_root / "cross").is_dir():
        problems.extend(
            f"{rel} is not in CONTRACT_TESTS"
            for path in sorted((tests_root / "cross").rglob("test_*.py"))
            if (rel := path.relative_to(backend_root).as_posix()) not in CONTRACT_TESTS
        )
    for folder in ("cross", "connectors"):
        if (tests_root / folder).is_dir() and not (tests_root / folder / "__init__.py").is_file():
            problems.append(f"tests/{folder}/ has no __init__.py")
    folders = (
        sorted(
            p
            for p in (tests_root / "connectors").iterdir()
            if p.is_dir() and p.name != "__pycache__"
        )
        if (tests_root / "connectors").is_dir()
        else []
    )
    if not folders:
        return problems
    src_connectors = backend_root / "src" / "meho_backplane" / "connectors"
    names = connector_names(src_connectors)
    importers = importers_by_connector(backend_root / "src", names)
    helpers = helper_connectors(backend_root, names)
    for folder in folders:
        rel = f"tests/connectors/{folder.name}/"
        if folder.name not in names:
            problems.append(f"{rel} is not named after a connector")
            continue
        if not (folder / "__init__.py").is_file():
            problems.append(f"{rel} has no __init__.py")
        if connector_closure(folder.name, importers) is None:
            problems.append(f"code outside the connector folders uses {folder.name!r}")
        for path in sorted(folder.rglob("*.py")):
            used = imported_names(path.read_text(encoding="utf-8"), _module_of(path, backend_root))
            file = path.relative_to(backend_root).as_posix()
            if used is None:
                others = set(names) - {folder.name}
            else:
                others = _connectors_in(used, names).union(
                    *(helpers[name] for name in used if name in helpers)
                ) - {folder.name}
            if others:
                problems.append(f"{file} uses other connectors: {', '.join(sorted(others))}")
    return problems


def _main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = parser.add_subparsers(dest="command", required=True)
    detect_parser = sub.add_parser("detect", help="print the connector name, or nothing")
    detect_parser.add_argument("--repo-root", type=Path, default=Path("."))
    select_parser = sub.add_parser("select", help="print the test files of the short run")
    select_parser.add_argument("--connector", required=True)
    select_parser.add_argument("--backend-root", type=Path, default=Path("."))
    args = parser.parse_args(argv)

    if args.command == "detect":
        print(detect(sys.stdin, args.repo_root))
        return 0
    try:
        selected = select(args.connector, sys.stdin, args.backend_root)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    contract = sum(1 for name in selected if name in CONTRACT_TESTS)
    print(
        f"connector {args.connector}: {len(selected)} test files "
        f"({contract} contract files, {len(selected) - contract} connector files)",
        file=sys.stderr,
    )
    for name in selected:
        print(name)
    return 0


if __name__ == "__main__":
    sys.exit(_main())
