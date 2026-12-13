# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Tests for the curated connector-spec catalog (Goal #214 on-ramp; #743).

Coverage matrix (Task #743 acceptance criteria):

* **(a) The shipped catalog parses cleanly** — :func:`load_catalog`
  returns a validated :class:`ConnectorSpecCatalog` with one entry per
  v0.3.0 connector.
* **(b) Every ``requires_connector_class`` is registered** —
  :func:`validate_catalog_registry_coverage` cross-checks each entry
  against :func:`all_connectors_v2` with the seven connectors registered.
* **(c) Every ``spec_info_version`` is PEP 440** — the field validator
  rejects a non-PEP-440 string; every present value in the real catalog
  parses via :class:`packaging.version.Version`.

Plus schema-strictness, the malformed-catalog crash path, the
typed-vs-generic ``upstream`` contract, and the ``GET
/api/v1/connectors/catalog`` route the CLI verbs (#915) consume.
"""

from __future__ import annotations

import contextlib
import uuid
from unittest.mock import MagicMock
from urllib.parse import urlparse

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from packaging.version import Version
from pydantic import ValidationError
from sqlalchemy import select

from meho_backplane.api.v1.connectors_ingest import (
    catalog_endpoint,
)
from meho_backplane.api.v1.connectors_ingest import (
    router as connectors_ingest_router,
)
from meho_backplane.audit import AuditMiddleware
from meho_backplane.connectors.meho_automation import ingest_safety as meho_automation_ingest_safety
from meho_backplane.connectors.registry import (
    all_connectors_v2,
    register_connector_v2,
)
from meho_backplane.middleware import RequestContextMiddleware
from meho_backplane.operations.ingest.catalog import (
    PROFILE_RESOURCE_PACKAGE,
    SPEC_RESOURCE_PACKAGE,
    CatalogError,
    ConnectorSpecCatalog,
    ConnectorSpecEntry,
    OpAllowlistEntry,
    info_version_matches_compatibility,
    load_catalog,
    load_entry_profile,
    load_entry_spec,
    load_profile_resource,
    load_spec_resource,
    op_allowlist_for,
    parse_catalog,
    validate_catalog_registry_coverage,
    validate_shipped_artifacts,
)
from tests.fixtures.catalog import (
    FIXTURE_CATALOG_PACKAGE,
    FIXTURE_PROFILE_RESOURCE,
    FIXTURE_SPEC_RESOURCE,
    fixture_entry,
    load_fixture_catalog,
)

# The catalog entries currently shipped: the public connectors plus
# ``gh/3`` (G3.11-T3 #1223 -- the GitHub REST API entry that consumes the
# GitHubRestConnector class shipped by G3.11-T1 #1221). The VMware rows left
# with evoila's own connectors; they ship in the private connector package.
# The test row for the shipped-spec path (``_fixture/1.0``) is not here: it
# is test data in ``tests/fixtures/catalog/``.
# The ``gh`` row's ``version`` field stores the
# digit-prefix ``"3"`` (G3.11-T8 #1242 reconciled the catalog with
# the registry's parse-friendly form -- the dispatcher's
# parse_connector_id pins version to ``^[0-9][A-Za-z0-9._]*$``);
# the upstream "v3" label lives in the row's ``notes`` and in
# docs/cross-repo/github-connector.md.
_EXPECTED_PRODUCT_VERSION = {
    ("harbor", "2.x"),
    ("gh", "3"),
    ("vault", "1.x"),
    ("k8s", "1.x"),
    ("bind9", "9.x"),
    # meho-automation add-on: profile-backed generic connector with NO
    # vendored spec (ingested at registration from the add-on's
    # /openapi.json). Public #3571 oauth2_mint external issuer.
    ("mehoauto", "0.1.0"),
}
_TYPED_PRODUCTS = {"vault", "k8s", "bind9"}
# Profile-backed rows that ship NO spec at all: null ``upstream`` and null
# ``spec_resource`` (the OpenAPI is ingested at registration time from the
# live target's ``/openapi.json`` via the operator ``--spec`` on-ramp, never
# vendored). They carry a ``profile_resource`` and ``catalog_ingest:
# spec-only``. The meho-automation add-on is the first such row.
_RUNTIME_SPEC_PRODUCTS = {"mehoauto"}


@pytest.fixture(autouse=True)
def _settings_env(monkeypatch: pytest.MonkeyPatch) -> None:
    """Pin the Keycloak + Vault settings the auth dependency reads.

    The unauthenticated-401 route test drives a request through
    ``require_role``, which constructs :class:`Settings` (Keycloak *and*
    Vault fields are required). Every test file pins these (see
    ``conftest.py`` and the sibling ``test_api_v1_connectors_ingest.py``);
    CI runs with a clean env, so the fixture — not the ambient shell —
    must provide them.
    """
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", "https://keycloak.test/realms/meho")
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", "meho-backplane")
    monkeypatch.setenv("KEYCLOAK_JWKS_CACHE_TTL_SECONDS", "300")
    monkeypatch.setenv("KEYCLOAK_JWT_LEEWAY_SECONDS", "30")
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    monkeypatch.setenv("VAULT_OIDC_ROLE", "meho-mcp")
    monkeypatch.setenv("VAULT_OIDC_MOUNT_PATH", "jwt")


def _entry(**overrides: object) -> ConnectorSpecEntry:
    """Build a minimal valid entry, overriding fields as needed."""
    base: dict[str, object] = {
        "product": "demo",
        "version": "1.0",
        "impl_id": "demo-rest",
        "requires_connector_class": "DemoConnector",
    }
    base.update(overrides)
    return ConnectorSpecEntry.model_validate(base)


# ---------------------------------------------------------------------------
# (a) The shipped catalog parses + has the expected coverage
# ---------------------------------------------------------------------------


def test_shipped_catalog_parses_cleanly() -> None:
    catalog = load_catalog()
    assert isinstance(catalog, ConnectorSpecCatalog)
    pairs = {(e.product, e.version) for e in catalog.entries}
    assert pairs == _EXPECTED_PRODUCT_VERSION


def test_shipped_catalog_typed_connectors_have_null_upstream() -> None:
    """Typed connectors carry ``upstream: null``; generic ones carry URLs."""
    for entry in load_catalog().entries:
        if entry.product in _RUNTIME_SPEC_PRODUCTS:
            # Profile-backed but spec-less: ingested at registration from the
            # target's /openapi.json, never vendored. Null upstream + null
            # spec_resource + a profile_resource, listed spec-only.
            assert entry.upstream is None, f"{entry.product} ingests at runtime (null upstream)"
            assert entry.spec_resource is None, f"{entry.product} vendors no spec"
            assert entry.profile_resource, f"{entry.product} needs a profile_resource"
            assert entry.catalog_ingest == "spec-only", f"{entry.product} must be spec-only"
        elif entry.product in _TYPED_PRODUCTS:
            assert entry.upstream is None, f"{entry.product} should be typed (null upstream)"
        else:
            assert entry.upstream, f"{entry.product} is generic and needs upstream URL(s)"


# ---------------------------------------------------------------------------
# (b) Registry coverage — every requires_connector_class is registered
# ---------------------------------------------------------------------------


@pytest.fixture
def _registered_connectors() -> set[str]:
    """Register the catalog connectors, return their class names.

    The autouse ``_isolate_global_registries`` fixture snapshots/restores
    the registry around each test; depending on collection order it may
    present an empty registry (cached imports do not re-fire the module-
    level ``register_connector_v2`` side effect). Registering defensively
    here — swallowing the duplicate-key ``RuntimeError`` — makes the
    coverage assertion order-independent under pytest-xdist.
    """
    from meho_backplane.connectors.bind9 import Bind9Connector
    from meho_backplane.connectors.github import GitHubRestConnector
    from meho_backplane.connectors.harbor import HarborConnector
    from meho_backplane.connectors.kubernetes import KubernetesConnector
    from meho_backplane.connectors.vault import VaultConnector

    for cls in (
        Bind9Connector,
        GitHubRestConnector,
        HarborConnector,
        KubernetesConnector,
        VaultConnector,
    ):
        # Swallow the duplicate-key RuntimeError when the connector is
        # already registered this session (cached import history).
        with contextlib.suppress(RuntimeError):
            register_connector_v2(
                product=cls.product,
                version=cls.version,
                impl_id=cls.impl_id,
                cls=cls,
            )
    return {cls.__name__ for cls in all_connectors_v2().values()}


def test_every_requires_connector_class_is_registered(
    _registered_connectors: set[str],
) -> None:
    for entry in load_catalog().entries:
        if entry.profile_resource is not None:
            # Profile-backed row (#1975): requires_connector_class names a
            # synthesised ProfiledRestConnector subclass materialised from
            # the profile (T5 #1971), which need not pre-exist in the
            # registry. The validator exempts these rows; the test mirrors
            # that exemption.
            continue
        assert entry.requires_connector_class in _registered_connectors


def test_catalog_product_field_matches_target_create_enum(
    _registered_connectors: set[str],
) -> None:
    """Catalog ``product`` aligns with the registered-product enum (Finding B).

    G0.16-T6 Finding B (#1312). Per
    ``docs/codebase/api-shape-conventions.md`` §3 (Enum vocabulary
    discipline), the ``TargetCreate`` enum and the catalog ``product``
    field must hold identical strings for every product they both
    name. RDC #771 Finding 6 caught the v0.7-era ``"sddc"`` vs
    ``"sddc-manager"`` mismatch where the catalog advertised one
    spelling and the connector class registered the other.

    The test guards the convention structurally: every catalog
    entry's ``product`` must be present in the
    ``registered_product_tokens`` set the OpenAPI
    ``TargetCreate.product`` enum is generated from. A future
    drift (typo on a new catalog entry, rename on a connector
    without updating the catalog) trips here at unit-test time
    instead of surfacing as a 422 on the operator's first POST.
    """
    from meho_backplane.connectors.registry import registered_product_tokens

    # Profile-backed rows (#1975) name a product whose ProfiledRestConnector
    # subclass is registered when the profile is materialised (T5 #1971),
    # not at catalog-parse time, so their product need not yet be in the
    # TargetCreate enum. Exempt them from the catalog-↔-enum alignment.
    catalog_products = {
        entry.product for entry in load_catalog().entries if entry.profile_resource is None
    }
    enum_products = set(registered_product_tokens())
    missing = catalog_products - enum_products
    assert missing == set(), (
        f"catalog declares product(s) {missing!r} that are not in the "
        "TargetCreate product enum; reconcile the catalog YAML or the "
        "connector class registration per docs/codebase/"
        "api-shape-conventions.md §3."
    )


# Listing-emitted ``product`` tokens whose registered v2 spelling does
# NOT equal the parser-derived listing token. Each entry is a known split
# where the v2-registry ``product`` and the token
# :func:`parse_connector_id` derives from the connector_id differ.
#
# Now empty and structurally enforced so. G0.18-T2 (#1355) reconciled the
# SDDC case via a write-time alias; G0.26-T4 (#1798) reconciled vRLI by
# aligning the connector to ``product="vrli"``; #1814 (Initiative #1810)
# realigned the last four (``hetzner``, ``vcfa``, ``fleet``, ``vrops``) to
# their short, dispatch-canonical registry token and dropped the now-
# redundant ``sddc`` alias; #1816 promoted the registration round-trip
# check to a hard-fail and #1817 retired the write-time alias bridge
# (``PRODUCT_ALIASES`` / ``canonical_product_token``) entirely. Every
# shipped connector's listing token now *equals* its registered product —
# there is no alias hop left — so the allowlist is empty and the
# structural test below catches a *new* divergence directly.
#
# Each row is ``(listing_token, registry_product)``. Adding a token here
# would acknowledge an operator-visible 422 on ``POST /api/v1/targets``
# with the listing spelling; with the alias bridge gone the only fix for
# a real split is to rename the connector registration so it round-trips.
_KNOWN_LISTING_PRODUCT_DRIFT: dict[str, str] = {}


def test_listing_product_round_trips_through_target_create_validator(
    _registered_connectors: set[str],
) -> None:
    """Every connector's listing ``product`` is accepted by ``POST /api/v1/targets``.

    G0.18-T2 (#1355) — extends the catalog-↔-enum check above with
    the half RDC #789 Finding 6 caught the hard way: the
    ``meho connector list`` token is the **parser-derived** product
    (what
    :func:`~meho_backplane.operations._lookup.parse_connector_id`
    extracts from the connector_id), not the v2-registry ``product``
    field. For SDDC the registry stores ``"sddc-manager"`` but the
    listing emits ``"sddc"`` (load-bearing for the #773
    connector_id round-trip), so the catalog-↔-enum check alone
    misses the operator-facing split: copying the listing token into
    a create still 422'd.

    The bridge for that split was once
    :data:`~meho_backplane.connectors.registry.PRODUCT_ALIASES` +
    ``canonical_product_token``; #1814 (Initiative #1810) realigned the
    connectors and #1817 retired the bridge, so the listing token must now
    **equal** a registered product token directly. This test asserts the
    round-trip structurally — every shipped connector's listing token must
    be a registered product token, otherwise the operator's first POST
    fails. A future connector whose listing-emitted product is not a
    registered token trips here at unit-test time, not on the next dogfood
    cycle.

    The five connectors that once carried the same split shape SDDC
    did pre-reconciliation (hetzner-robot, vcf-automation, vcf-fleet,
    vcf-logs, vcf-operations) have all been realigned to their short,
    dispatch-canonical registry token (vcf-logs by #1798; the other
    four by #1814 / Initiative #1810), so
    :data:`_KNOWN_LISTING_PRODUCT_DRIFT` is now empty — every shipped
    connector's listing token round-trips through the create validator.
    The test still catches a *new* drift outside that (empty) allowlist.
    """
    from meho_backplane.connectors.registry import registered_product_tokens
    from meho_backplane.operations._lookup import parse_connector_id

    enum_products = set(registered_product_tokens())
    unreachable: list[tuple[str, str]] = []
    for _registry_product, version, impl_id in sorted(all_connectors_v2().keys()):
        if not version or not impl_id:
            # Wildcard / v1-compat (``(product, "", "")``) rows are
            # dropped by ``_resolve_class_only_natural_key`` before
            # they reach the operator-facing listing, so they don't
            # contribute a listing token to round-trip.
            continue
        connector_id = f"{impl_id}-{version}"
        try:
            parsed_product, parsed_version, parsed_impl_id = parse_connector_id(connector_id)
        except ValueError:
            # Parser-incompatible id shape; the listing drops with a
            # structured log line.
            continue
        if (parsed_version, parsed_impl_id) != (version, impl_id):
            # Lossy parse — the dispatcher couldn't recover the
            # registered triple from the rendered connector_id, so
            # the listing drops the row. Out of scope for the
            # round-trip check.
            continue
        if parsed_product in _KNOWN_LISTING_PRODUCT_DRIFT:
            # Acknowledged adjacent finding — a split outside this
            # task's scope. The allowlist entry asserts the
            # operator-visible 422 is known and awaiting a rename task.
            continue
        if parsed_product not in enum_products:
            unreachable.append((connector_id, parsed_product))
    assert unreachable == [], (
        f"connector(s) emit a listing ``product`` that does not match a "
        f"registered product token (and is not in the explicit "
        f"_KNOWN_LISTING_PRODUCT_DRIFT allowlist): {unreachable!r}. "
        f"An operator copying this token into POST /api/v1/targets "
        f"will hit a 422. The write-time alias bridge was retired by "
        f"#1817, so the fix is to rename the connector registration so "
        f"registry and parser agree — or, if the split is intentional "
        f"and scoped to a separate task, add a "
        f"_KNOWN_LISTING_PRODUCT_DRIFT entry."
    )


def test_validate_catalog_registry_coverage_passes_for_shipped_catalog(
    _registered_connectors: set[str],
) -> None:
    validate_catalog_registry_coverage()  # must not raise


def test_validate_catalog_registry_coverage_raises_on_unknown_class() -> None:
    bogus = ConnectorSpecCatalog(
        entries=(_entry(requires_connector_class="NoSuchConnector999"),),
    )
    with pytest.raises(CatalogError, match="unregistered connector class"):
        validate_catalog_registry_coverage(bogus)


# ---------------------------------------------------------------------------
# (d) Shipped-spec / profile mechanism — #1964 T1 #1975
#
# A catalog row may carry a packaged spec_resource / profile_resource;
# the catalog-driven ingest route loads the spec bytes inline (bypassing
# an un-fetchable upstream), the validator exempts profile-backed rows
# from the class-presence + triple checks, and every shipped artifact is
# dry-run-parsed at startup (boot crashes on a malformed one).
# ---------------------------------------------------------------------------


def test_profile_backed_row_exempt_from_class_presence() -> None:
    """A profile-backed row passes the validator with no registered class.

    The synthesised ProfiledRestConnector subclass (T5 #1971) need not
    exist when the boot-time validator runs, so a row carrying
    ``profile_resource`` must NOT trip the unregistered-class assertion
    even against an empty registry.
    """
    cat = ConnectorSpecCatalog(
        entries=(
            _entry(
                product="prof",
                version="1.0",
                impl_id="prof-rest",
                requires_connector_class="ProfiledRestConnector_prof_1_0",
                profile_resource="some_profile.yaml",
            ),
        ),
    )
    # Must not raise even though the class / triple are unregistered.
    validate_catalog_registry_coverage(cat)


def test_non_profile_row_still_enforces_class_presence() -> None:
    """The exemption is profile-gated: a plain row still fails on a bogus class."""
    cat = ConnectorSpecCatalog(
        entries=(_entry(requires_connector_class="NoSuchConnector999"),),
    )
    with pytest.raises(CatalogError, match="unregistered connector class"):
        validate_catalog_registry_coverage(cat)


def test_resource_name_rejects_path_traversal() -> None:
    """spec_resource / profile_resource must be a single safe segment."""
    for bad in ("../escape.yaml", "sub/dir.yaml", "a\\b.yaml", "  "):
        with pytest.raises(ValidationError):
            _entry(spec_resource=bad)
        with pytest.raises(ValidationError):
            _entry(profile_resource=bad)


def test_load_spec_resource_reads_the_test_spec() -> None:
    """A spec resource resolves to the text of the file in its package."""
    text = load_spec_resource(FIXTURE_SPEC_RESOURCE, package=FIXTURE_CATALOG_PACKAGE)
    assert "openapi:" in text
    assert "/things" in text


def test_load_profile_resource_reads_the_test_profile() -> None:
    text = load_profile_resource(FIXTURE_PROFILE_RESOURCE, package=FIXTURE_CATALOG_PACKAGE)
    assert "scheme: basic" in text


def test_test_catalog_rows_read_their_files_from_the_test_folder() -> None:
    """The test row reads its spec and profile from the test folder, not from MEHO."""
    entry = fixture_entry()
    assert entry.source_package == FIXTURE_CATALOG_PACKAGE
    assert "/things" in load_entry_spec(entry)
    assert "scheme: basic" in load_entry_profile(entry)


def test_load_spec_resource_missing_raises_catalog_error() -> None:
    with pytest.raises(CatalogError, match="not found under"):
        load_spec_resource("definitely_not_a_real_spec.yaml")


def test_resource_packages_are_importable() -> None:
    """The shipped resource packages (in-package data) exist and are addressable."""
    from importlib.resources import files

    assert files(SPEC_RESOURCE_PACKAGE).is_dir()
    assert files(PROFILE_RESOURCE_PACKAGE).is_dir()


def test_resource_packages_ship_no_test_fixture() -> None:
    """Test data stays in the tests: no fixture file ships in MEHO's resource packages."""
    from importlib.resources import files

    for package in (SPEC_RESOURCE_PACKAGE, PROFILE_RESOURCE_PACKAGE):
        names = [item.name for item in files(package).iterdir()]
        assert not [name for name in names if "fixture" in name], (package, names)


def test_shipped_catalog_has_no_test_fixture_row() -> None:
    assert load_catalog().get("_fixture", "1.0") is None
    assert all("fixture" not in e.impl_id for e in load_catalog().entries)


def test_validate_shipped_artifacts_passes_for_shipped_catalog() -> None:
    """Every shipped spec/profile dry-run-parses cleanly at boot."""
    validate_shipped_artifacts()  # must not raise


def test_validate_shipped_artifacts_passes_for_the_test_catalog() -> None:
    """The test row's spec and profile pass the start-up check from the test folder."""
    validate_shipped_artifacts(load_fixture_catalog())  # must not raise


# ---------------------------------------------------------------------------
# (#1964 T2 #1976) The real vmware/sddc shipped specs + profiles
# ---------------------------------------------------------------------------


def test_validate_shipped_artifacts_crashes_on_missing_spec() -> None:
    cat = ConnectorSpecCatalog(
        entries=(
            _entry(
                product="prof",
                version="1.0",
                impl_id="prof-rest",
                requires_connector_class="ProfiledRestConnector_prof",
                spec_resource="missing_spec.yaml",
            ),
        ),
    )
    with pytest.raises(CatalogError, match="not found under"):
        validate_shipped_artifacts(cat)


def test_validate_shipped_artifacts_crashes_on_malformed_spec(
    tmp_path: object,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A shipped spec that parses as YAML but isn't a valid OpenAPI doc crashes boot.

    Patches ``load_spec_resource`` to return a YAML document with no
    ``paths`` key — well-formed YAML, invalid OpenAPI — and asserts the
    boot guard surfaces it via the real ``parse_openapi`` (not a cheap
    well-formedness check), wrapped in a ``CatalogError``.
    """
    import meho_backplane.operations.ingest.catalog as catalog_mod

    monkeypatch.setattr(
        catalog_mod,
        "load_spec_resource",
        lambda _name, **_: "openapi: '3.1.0'\ninfo:\n  title: bad\n  version: '1.0'\n",
    )
    cat = ConnectorSpecCatalog(
        entries=(
            _entry(
                product="prof",
                version="1.0",
                impl_id="prof-rest",
                requires_connector_class="ProfiledRestConnector_prof",
                spec_resource="some_spec.yaml",
            ),
        ),
    )
    with pytest.raises(CatalogError, match="failed dry-run parse"):
        validate_shipped_artifacts(cat)


def test_validate_shipped_artifacts_crashes_on_malformed_profile(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A shipped profile naming a reserved/unknown auth scheme crashes boot."""
    import meho_backplane.operations.ingest.catalog as catalog_mod

    bad_profile = (
        "product: prof\n"
        "version: '1.0'\n"
        "auth:\n"
        "  scheme: not_a_real_scheme\n"
        "  secret_fields: [token]\n"
        "fingerprint:\n"
        "  path: /v\n"
        "  version_key: version\n"
        "probe: delegate\n"
        "pagination:\n"
        "  strategy: none\n"
        "  items_key: items\n"
    )
    monkeypatch.setattr(catalog_mod, "load_profile_resource", lambda _name, **_: bad_profile)
    cat = ConnectorSpecCatalog(
        entries=(
            _entry(
                product="prof",
                version="1.0",
                impl_id="prof-rest",
                requires_connector_class="ProfiledRestConnector_prof",
                profile_resource="some_profile.yaml",
            ),
        ),
    )
    with pytest.raises(CatalogError, match="failed dry-run parse"):
        validate_shipped_artifacts(cat)


# ---------------------------------------------------------------------------
# (b') Triple registration — G3.11-T10 #1253 extension
#
# The class-presence check above catches the case where the connector
# class isn't registered at all. The triple-registration check below
# catches the T8 #1242 class of bug: the class IS registered, but under
# a different (product, version, impl_id) key than the catalog row
# names. The shipped catalog is exercised by
# test_validate_catalog_registry_coverage_passes_for_shipped_catalog
# (same fixture covers both axes); the dedicated tests below focus on
# the synthetic-drift envelope shape per the G0.14-T11 #1141 convention.
# ---------------------------------------------------------------------------


def test_validate_catalog_registry_coverage_raises_on_triple_drift(
    _registered_connectors: set[str],
) -> None:
    """The exact T8 #1242 shape: catalog ``v3`` vs registry ``3``.

    ``GitHubRestConnector`` is registered (by ``_registered_connectors``)
    under the triple ``("gh", "3", "gh-rest")`` — the class-presence
    check passes — but the synthetic catalog row names the pre-T8
    drifted ``("gh", "v3", "gh-rest")`` triple, which is NOT in the
    registry. The validator must raise ``CatalogError`` with the
    ``catalog_registry_triple_mismatch:`` code prefix and the
    closest-same-product hint.
    """
    drifted = ConnectorSpecCatalog(
        entries=(
            _entry(
                product="gh",
                version="v3",  # drifted from registry's "3"
                impl_id="gh-rest",
                requires_connector_class="GitHubRestConnector",
            ),
        ),
    )
    with pytest.raises(CatalogError) as exc_info:
        validate_catalog_registry_coverage(drifted)
    msg = str(exc_info.value)
    assert msg.startswith("catalog_registry_triple_mismatch:"), msg
    # (a) The catalog triple is named verbatim.
    assert "product='gh'" in msg and "version='v3'" in msg and "impl_id='gh-rest'" in msg
    # (b) The closest registered triple for the same product is the
    # canonical post-T8 form — `version='3'` (no leading 'v').
    assert "closest registered triple" in msg
    assert "version='3'" in msg
    # (c) The remediation imperative names both source-of-truth files
    # and points at the error-message-shape doc.
    assert "catalog.yaml" in msg
    assert "register_connector_v2" in msg
    assert "error-message-shape.md" in msg


def test_validate_catalog_registry_coverage_drift_hint_falls_back_to_global(
    _registered_connectors: set[str],
) -> None:
    """Product slug typo'd → hint falls back to the closest GLOBAL triple.

    When the catalog row's ``product`` doesn't match ANY registered
    triple, the same-product hint logic has nothing to compare against;
    the validator should still produce a useful hint by matching the
    full ``product|version|impl_id`` string against every registered
    triple. The shipped catalog has ``("k8s", "1.x", "k8s")`` registered,
    so a row claiming ``("k8z", "1.x", "k8s")`` (one-character product
    typo) should surface ``k8s`` as the closest hint.
    """
    typo = ConnectorSpecCatalog(
        entries=(
            _entry(
                product="k8z",
                version="1.x",
                impl_id="k8s",
                requires_connector_class="KubernetesConnector",
            ),
        ),
    )
    with pytest.raises(CatalogError) as exc_info:
        validate_catalog_registry_coverage(typo)
    msg = str(exc_info.value)
    assert "catalog_registry_triple_mismatch:" in msg
    assert "product='k8z'" in msg
    # Hint resolves to the closest globally — k8s with version 1.x.
    assert "product='k8s'" in msg
    assert "version='1.x'" in msg


# ---------------------------------------------------------------------------
# (c) spec_info_version is PEP 440
# ---------------------------------------------------------------------------


def test_shipped_catalog_spec_info_versions_are_pep440() -> None:
    for entry in load_catalog().entries:
        if entry.spec_info_version is not None:
            Version(entry.spec_info_version)  # raises InvalidVersion on failure


def test_entry_accepts_valid_pep440_spec_info_version() -> None:
    assert _entry(spec_info_version="9.0.1").spec_info_version == "9.0.1"


def test_entry_rejects_non_pep440_spec_info_version() -> None:
    with pytest.raises(ValidationError, match="PEP 440"):
        _entry(spec_info_version="not-a-version")


# ---------------------------------------------------------------------------
# (d) spec_info_versions_compatible — G0.16-T6 Finding H (#1312)
# ---------------------------------------------------------------------------


def test_entry_accepts_wildcard_compatibility_specifier() -> None:
    entry = _entry(spec_info_versions_compatible=["9.0.x"])
    assert entry.spec_info_versions_compatible == ("9.0.x",)


def test_entry_accepts_pep440_specifier_set_compatibility_specifier() -> None:
    # Under T5 (#1307)'s strict-superset grammar, PEP 440 specifier sets
    # are accepted alongside glob shapes (any-of semantics across patterns).
    entry = _entry(spec_info_versions_compatible=[">=9.0,<10.0"])
    assert entry.spec_info_versions_compatible == (">=9.0,<10.0",)


def test_entry_rejects_bad_wildcard_prefix() -> None:
    with pytest.raises(ValidationError, match=r"neither a glob.*nor a valid PEP 440 specifier set"):
        _entry(spec_info_versions_compatible=["not-a-version.x"])


def test_entry_rejects_lone_dotx_specifier() -> None:
    with pytest.raises(ValidationError, match=r"neither a glob.*nor a valid PEP 440 specifier set"):
        _entry(spec_info_versions_compatible=[".x"])


def test_entry_rejects_empty_compatibility_list() -> None:
    with pytest.raises(ValidationError, match="non-empty list"):
        _entry(spec_info_versions_compatible=[])


def test_spec_info_version_matches_wildcard_specifier() -> None:
    """The release-tuple-prefix wildcard match (G0.16-T6 Finding H #1312).

    Per ``docs/codebase/api-shape-conventions.md`` §9 the wildcard
    matches anything whose release-tuple starts with the prefix
    before ``.x``. ``"9.0.x"`` accepts ``9.0``, ``9.0.0``,
    ``9.0.0.0``, ``9.0.3``; rejects ``9.1.0`` and ``8.0.0.0``.
    """
    from meho_backplane.operations.ingest.catalog import (
        spec_info_version_matches_compatibility_specifier as match,
    )

    # Wildcard matches.
    assert match("9.0", "9.0.x")
    assert match("9.0.0", "9.0.x")
    assert match("9.0.0.0", "9.0.x")
    assert match("9.0.3", "9.0.x")
    # Wildcard rejects.
    assert not match("9.1.0", "9.0.x")
    assert not match("8.0.0.0", "9.0.x")
    # Bare specifier exact / prefix.
    assert match("9.0.0.0", "9.0")
    assert match("9.0.0.0", "9.0.0.0")
    assert not match("9.1.0", "9.0")
    # Non-PEP-440 spec → ``False`` (not an exception; see helper docstring).
    assert not match("not-a-version", "9.0.x")


# ---------------------------------------------------------------------------
# Schema strictness + malformed-catalog crash path
# ---------------------------------------------------------------------------


def test_entry_rejects_unknown_field() -> None:
    with pytest.raises(ValidationError):
        _entry(typo_field="oops")


def test_entry_rejects_bad_sha256() -> None:
    with pytest.raises(ValidationError, match="64 lowercase hex"):
        _entry(sha256="deadbeef")


def test_entry_rejects_empty_upstream_list() -> None:
    with pytest.raises(ValidationError):
        _entry(upstream=[])


def test_entry_strips_identifier_whitespace() -> None:
    entry = _entry(product="  vmware  ", impl_id=" vmware-rest ")
    assert entry.product == "vmware"
    assert entry.impl_id == "vmware-rest"


def test_entry_rejects_whitespace_only_identifier() -> None:
    with pytest.raises(ValidationError, match="blank or whitespace-only"):
        _entry(version="   ")


def test_entry_strips_upstream_urls() -> None:
    entry = _entry(upstream=["  https://example.test/spec.yaml  "])
    assert entry.upstream == ("https://example.test/spec.yaml",)


def test_catalog_rejects_duplicate_product_version() -> None:
    with pytest.raises(ValidationError, match="duplicate catalog entry"):
        ConnectorSpecCatalog(entries=(_entry(), _entry()))


def test_parse_catalog_rejects_non_mapping() -> None:
    with pytest.raises(CatalogError, match="mapping with an 'entries' key"):
        parse_catalog("- just\n- a\n- list\n")


def test_parse_catalog_rejects_malformed_yaml() -> None:
    with pytest.raises(CatalogError, match="not valid YAML"):
        parse_catalog("entries: [unterminated\n")


def test_parse_catalog_rejects_unknown_top_level_field() -> None:
    with pytest.raises(CatalogError, match="schema validation"):
        parse_catalog("entries: []\nbogus: 1\n")


# ---------------------------------------------------------------------------
# GET /api/v1/connectors/catalog route (consumed by the #915 CLI verbs)
# ---------------------------------------------------------------------------


def _build_app() -> FastAPI:
    app = FastAPI()
    app.add_middleware(AuditMiddleware)
    app.add_middleware(RequestContextMiddleware)
    app.include_router(connectors_ingest_router)
    return app


def test_catalog_route_is_mounted() -> None:
    paths = _build_app().openapi()["paths"]
    assert "/api/v1/connectors/catalog" in paths


def test_catalog_unauthenticated_returns_401() -> None:
    client = TestClient(_build_app())
    response = client.get("/api/v1/connectors/catalog")
    assert response.status_code == 401


async def test_catalog_endpoint_returns_all_entries() -> None:
    # The handler ignores the operator (it returns global reference data);
    # require_role already gates auth, exercised by the 401 test above.
    # response_model=CatalogListResponse → the handler returns the typed
    # model (not a dict).
    response = await catalog_endpoint(operator=MagicMock())
    returned = {(e.product, e.version) for e in response.catalog}
    assert returned == _EXPECTED_PRODUCT_VERSION


async def test_catalog_answer_does_not_show_the_attributes_overlay() -> None:
    response = await catalog_endpoint(operator=MagicMock())
    for entry in response.model_dump(mode="json")["catalog"]:
        assert "attributes_overlay" not in entry
    schema = _build_app().openapi()["components"]["schemas"]
    assert "attributes_overlay" not in schema["ConnectorSpecEntry"]["properties"]


# ---------------------------------------------------------------------------
# spec_info_versions_compatible (G0.16-T5 #1307 label-vs-spec decoupling opt-in)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("pattern", "matching", "non_matching"),
    [
        # Glob: one fixed major, two wildcards.
        ("1.x.x", ["1.0", "1.1.4", "1.99.99"], ["0.9", "2.0", "2.1.0"]),
        # Glob: one fixed major, one wildcard.
        ("9.x", ["9.0", "9.99"], ["8.99", "10.0"]),
        # Glob: fixed major + minor, one wildcard.
        ("9.0.x", ["9.0", "9.0.0.0", "9.0.99"], ["9.1", "9.1.0"]),
        # PEP 440 specifier set passes through verbatim.
        (">=1.0,<2.0", ["1.0", "1.99"], ["0.9", "2.0"]),
        # PEP 440 compatible-release operator.
        ("~=1.4", ["1.4", "1.4.0", "1.99"], ["1.3.99", "2.0"]),
    ],
)
def test_compatibility_glob_and_specifier_shapes_round_trip(
    pattern: str, matching: list[str], non_matching: list[str]
) -> None:
    """Both glob and SpecifierSet entries match expected versions."""
    entry = _entry(spec_info_versions_compatible=[pattern])
    assert entry.spec_info_versions_compatible == (pattern,)
    for v in matching:
        assert info_version_matches_compatibility(v, (pattern,)), f"{v!r} should match {pattern!r}"
    for v in non_matching:
        assert not info_version_matches_compatibility(v, (pattern,)), (
            f"{v!r} should not match {pattern!r}"
        )


def test_compatibility_match_handles_multiple_patterns() -> None:
    """Any-of semantics: a version matches the band if any pattern accepts it."""
    patterns = ("1.x.x", "2.0.x")
    assert info_version_matches_compatibility("1.5.0", patterns)
    assert info_version_matches_compatibility("2.0.99", patterns)
    assert not info_version_matches_compatibility("2.1.0", patterns)


def test_compatibility_match_returns_false_for_non_pep440_version() -> None:
    """Non-PEP-440 ``info.version`` strings short-circuit to False."""
    assert not info_version_matches_compatibility("acme-2024Q3", ("1.x",))


def test_entry_accepts_no_opt_in() -> None:
    """``spec_info_versions_compatible=None`` is the default (no opt-in)."""
    assert _entry().spec_info_versions_compatible is None


@pytest.mark.parametrize(
    "bad_pattern",
    [
        "x",  # no fixed prefix
        "1.x.y",  # non-x trailing wildcard
        "1.2",  # no wildcard at all
        "not-a-version",  # neither glob nor PEP 440
        "",  # blank
    ],
)
def test_entry_rejects_malformed_compatibility_pattern(bad_pattern: str) -> None:
    with pytest.raises(ValidationError):
        _entry(spec_info_versions_compatible=[bad_pattern])


def test_shipped_catalog_gh3_carries_compatibility_opt_in() -> None:
    """The gh/3 row uses the new field to decouple label '3' from info.version '1.x'."""
    catalog = load_catalog()
    gh = catalog.get("gh", "3")
    assert gh is not None
    assert gh.spec_info_versions_compatible == ("1.x.x",)
    # The shipped info.version (1.1.4) must fall inside the declared band.
    assert info_version_matches_compatibility("1.1.4", gh.spec_info_versions_compatible)


def test_shipped_catalog_only_gh_row_opts_in() -> None:
    """The opt-in is targeted. ``gh`` opts in to bridge the v3-vs-1.1.4
    divergence (T5 #1307). All other rows keep
    ``spec_info_versions_compatible`` null."""
    expected_opt_in = {"gh"}
    for entry in load_catalog().entries:
        if entry.product in expected_opt_in:
            continue
        assert entry.spec_info_versions_compatible is None, (
            f"{entry.product}/{entry.version} unexpectedly opts in"
        )


# ---------------------------------------------------------------------------
# catalog_ingest classifier (G0.18-T8 #1361 / RDC #789 N8) — declarative
# input the listing's next_step hint reads to avoid over-promising
# --catalog ingest against HTML-portal / fqdn-templated upstreams.
# ---------------------------------------------------------------------------


def test_entry_defaults_to_catalog_ingest_supported() -> None:
    """``catalog_ingest`` defaults to ``"supported"`` for back-compat.

    Pre-G0.18-T8 catalog rows never named the field; their semantics
    were "upstream is fetchable -> --catalog works". The default
    preserves that — only rows that explicitly opt into ``"spec-only"``
    nudge the listing toward the manual-mode verb.
    """
    assert _entry().catalog_ingest == "supported"


def test_entry_accepts_catalog_ingest_spec_only() -> None:
    """An entry can opt into ``"spec-only"`` explicitly."""
    entry = _entry(catalog_ingest="spec-only")
    assert entry.catalog_ingest == "spec-only"


def test_entry_rejects_unknown_catalog_ingest_value() -> None:
    """Pydantic Literal-typing rejects values outside the two-element set."""
    with pytest.raises(ValidationError):
        _entry(catalog_ingest="maybe")  # type: ignore[arg-type]


def test_shipped_catalog_marks_runtime_only_rows_spec_only() -> None:
    """Only the meho-automation add-on row ships ``catalog_ingest: spec-only``.

    G0.18-T8 (#1361, RDC #789 N8) introduced the marker for rows that cannot
    drive ``meho connector ingest --catalog`` server-side. The add-on row is
    profile-backed but has NO vendored spec: it is ingested at registration
    from the live target's ``/openapi.json``, so the listing emits the honest
    ``--spec`` ``next_step`` hint. Every other shipped row is ``supported``.
    """
    spec_only_pairs = {("mehoauto", "0.1.0")}
    for entry in load_catalog().entries:
        if (entry.product, entry.version) in spec_only_pairs:
            assert entry.catalog_ingest == "spec-only", (
                f"{entry.product}/{entry.version} should be catalog_ingest: spec-only "
                "(runtime-only /openapi.json ingest)"
            )
        else:
            assert entry.catalog_ingest == "supported", (
                f"{entry.product}/{entry.version} should be catalog_ingest: supported"
            )


# ---------------------------------------------------------------------------
# Declarative ingest op allowlist (security review T3-F01) — the catalog is
# the data half; enforcement lives in operations/ingest/op_allowlist.py.
# ---------------------------------------------------------------------------


def test_entry_defaults_to_no_op_allowlist() -> None:
    """``op_allowlist=None`` is the default — absence keeps every op."""
    assert _entry().op_allowlist is None
    assert op_allowlist_for("demo", "1.0", impl_id="demo-rest") is None  # not a shipped product


def test_entry_accepts_an_op_allowlist_and_normalises_it() -> None:
    entry = _entry(
        op_allowlist=[
            {"method": "post", "path": " /api/v1/runs "},
            {"method": "POST", "path": "/api/v1/blueprints/{blueprint_id}/validate"},
        ]
    )
    assert entry.op_allowlist is not None
    # method upper-cased, path stripped.
    assert entry.op_allowlist[0].key == ("POST", "/api/v1/runs")
    assert entry.op_allowlist[1].key == ("POST", "/api/v1/blueprints/{blueprint_id}/validate")


def test_entry_rejects_empty_op_allowlist() -> None:
    """An explicit empty list is a config error, not 'drop everything'."""
    with pytest.raises(ValidationError, match=r"null .* or a non-empty list"):
        _entry(op_allowlist=[])


def test_entry_rejects_duplicate_op_allowlist_pairs() -> None:
    with pytest.raises(ValidationError, match="unique on"):
        _entry(
            op_allowlist=[
                {"method": "POST", "path": "/api/v1/runs"},
                {"method": "post", "path": "/api/v1/runs"},
            ]
        )


def test_op_allowlist_entry_rejects_relative_path() -> None:
    with pytest.raises(ValidationError, match="must start with '/'"):
        OpAllowlistEntry.model_validate({"method": "POST", "path": "api/v1/runs"})


def test_op_allowlist_entry_rejects_unknown_field() -> None:
    with pytest.raises(ValidationError):
        OpAllowlistEntry.model_validate({"method": "POST", "path": "/x", "typo": 1})


def test_shipped_mehoauto_row_declares_its_op_allowlist() -> None:
    """The shipped mehoauto row closes ingest to exactly launch/validate/gate,
    the run-node resume write a governed launcher nudges a failed node with
    (#3707), plus the two run-read GETs a governed launcher observes with
    (#3699), and the blueprint list GET. The human-only run-node skip route is
    deliberately absent."""
    allow = op_allowlist_for("mehoauto", "0.1.0", impl_id="mehoauto-rest")
    assert allow == {
        ("POST", "/api/v1/runs"),
        ("POST", "/api/v1/blueprints/{blueprint_id}/validate"),
        ("POST", "/api/v1/runs/{run_id}/gates/{node_id}/decision"),
        ("POST", "/api/v1/runs/{run_id}/nodes/{node_id}/resume"),
        ("GET", "/api/v1/runs/{run_id}"),
        ("GET", "/api/v1/runs"),
        ("GET", "/api/v1/blueprints"),
    }


def test_shipped_mehoauto_allowlist_covers_the_connector_safety_floor_keys() -> None:
    """Drift guard (T3-F01 crit. d): every op the connector-owned safety floor
    pins MUST be on the catalog allowlist, so a pinned op can actually persist;
    the set of pinned ops can never grow beyond the set of ops that may persist.
    The allowlist may additionally carry read ops that need no floor entry — the
    two run-read GETs and the blueprint list GET land ``safe`` naturally (below
    the ``caution`` write floor), so they are allowlisted but unpinned. If a floor key drops off the
    allowlist, or an unexpected op joins it, one of the two files drifted.
    """
    allow = op_allowlist_for("mehoauto", "0.1.0", impl_id="mehoauto-rest")
    floor = meho_automation_ingest_safety._CAUTION_OPS
    # Every caution-pinned op is allowlisted (a pinned op must be persistable).
    assert floor <= allow
    # The allowlist's extra entries are exactly the three read GETs, which
    # ride the generic ``safe`` tier and are deliberately floor-free.
    assert allow - floor == {
        ("GET", "/api/v1/runs/{run_id}"),
        ("GET", "/api/v1/runs"),
        ("GET", "/api/v1/blueprints"),
    }


def test_shipped_mehoauto_allowlist_excludes_the_run_node_skip_op() -> None:
    """The run-node SKIP op is human-only in the add-on and must never be
    allowlisted or floor-pinned (agents get resume, not skip). The allowlist
    keys on (method, path), so the skip pair — sharing resume's method but not
    its path — is not admitted and drops before persistence (#3707)."""
    allow = op_allowlist_for("mehoauto", "0.1.0", impl_id="mehoauto-rest")
    skip = ("POST", "/api/v1/runs/{run_id}/nodes/{node_id}/skip")
    assert skip not in allow
    assert skip not in meho_automation_ingest_safety._CAUTION_OPS
    # resume IS on-surface (the paired positive).
    assert ("POST", "/api/v1/runs/{run_id}/nodes/{node_id}/resume") in allow


def test_only_mehoauto_row_declares_an_op_allowlist() -> None:
    """The allowlist is opt-in and targeted; every other shipped row is None."""
    for entry in load_catalog().entries:
        if entry.product == "mehoauto":
            assert entry.op_allowlist is not None
        else:
            assert entry.op_allowlist is None, (
                f"{entry.product}/{entry.version} unexpectedly declares an op_allowlist"
            )


# ---------------------------------------------------------------------------
# Packaged-catalog upstream audit (G0.31-T #2334)
#
# Every FETCH-PATH ``upstream`` must be a directly-resolvable raw OpenAPI
# spec (a ``.yaml`` / ``.yml`` / ``.json`` resource), not an HTML
# documentation portal. The #2334 signal was a row whose ``upstream``
# pointed at a Broadcom Developer Portal landing page: the resolver fetched
# HTML, YAML-decoded it, and surfaced an opaque bare-400 ("could not decode
# spec ... line 33"). The route content-type guard
# (``catalog_entry_upstream_not_spec``, G0.15-T2 #1211) catches it at request
# time; this static audit catches the same drift earlier -- at catalog-parse
# time in CI -- generalized beyond the single Broadcom host to ANY non-raw
# upstream. Pairs with the route-level CI trip-wire
# ``test_dry_run_every_packaged_catalog_entry_is_success_or_structured_never_bare_400``
# in ``test_api_v1_connectors_ingest.py``.
# ---------------------------------------------------------------------------

_SPEC_URL_SUFFIXES = (".yaml", ".yml", ".json")


def _reaches_fetch_path(urls: tuple[str, ...]) -> bool:
    """True when every URL is non-templated, so the backend will fetch it.

    A row carrying any fqdn-templated URL (``<nsx-mgr-fqdn>``) is refused by
    ``catalog_entry_templated_upstream`` (422) before ``_load_spec_bytes``
    runs, so it never reaches the HTML-portal decode trap and is exempt.
    """
    return all(("<" not in url and ">" not in url) for url in urls)


def test_packaged_catalog_fetch_upstreams_are_raw_spec_urls_not_doc_portals() -> None:
    """Every fetchable ``upstream`` is a raw spec URL, not an HTML portal (#2334).

    Audits the shipped catalog: for each row that reaches the HTTP fetch path
    (non-null, fully non-templated ``upstream``), every URL must resolve to a
    raw OpenAPI resource -- its path ends in ``.yaml`` / ``.yml`` / ``.json``.
    A URL that is instead an HTML documentation portal (no spec suffix,
    e.g. ``https://developer.broadcom.com/xapis/.../latest/``) would fetch
    HTML and, absent the content-type guard, YAML-decode to a bare-400; even
    with the guard it degrades a catalog-driven ingest to a forced ``--spec``
    upload. Ship a MEHO-authored minimal spec via ``spec_resource`` (the
    #1976 on-ramp) or point at a raw-content mirror instead.

    Today only ``harbor`` (raw.githubusercontent.com ``swagger.yaml``) and
    ``gh`` (raw.githubusercontent.com ``api.github.com.json``) reach the
    fetch path, and both are raw-spec URLs. A future row (or URL edit) that
    drifts to a portal page trips here at unit-test time.
    """
    offenders: dict[tuple[str, str], list[str]] = {}
    for entry in load_catalog().entries:
        if entry.upstream is None or not _reaches_fetch_path(entry.upstream):
            continue
        for url in entry.upstream:
            path = urlparse(url).path.lower().rstrip("/")
            if not path.endswith(_SPEC_URL_SUFFIXES):
                offenders.setdefault((entry.product, entry.version), []).append(url)
    assert offenders == {}, (
        "packaged catalog row(s) point a fetchable ``upstream`` at a URL that "
        "is not a raw OpenAPI spec (.yaml/.yml/.json) -- typically an HTML "
        f"documentation portal that decodes to a bare-400: {offenders}. Point "
        "the row at a directly-resolvable raw-spec URL, or ship a MEHO-authored "
        "minimal spec via ``spec_resource`` (the #1976 on-ramp)."
    )


# ---------------------------------------------------------------------------
# next_step.verb round-trips to a dispatchable ingest (consumer-reported)
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_registered_next_step_verb_round_trips_to_dispatchable_ingest() -> None:
    """The ``vcfa`` registered-row ``next_step.verb`` ingests dispatchably.

    The consumer-reported false success was: an operator copying
    the verb ingested under a product the dispatcher never queried, so the
    catalog kept reporting ``registered, 0 ops``. #1814 (Initiative #1810)
    closed the underlying split by realigning ``VcfAutomationConnector`` to
    register under the short, dispatch-canonical ``product="vcfa"`` (vRLI
    was aligned earlier by G0.26-T4 #1798), and #1817 retired the
    register-time row reconciliation now that nothing diverges. This test
    pins the verb round-trip end-to-end against the realigned connector:

    1. The verb for the ``vcfa`` registered row emits the **registry**
       ``--product`` (``vcfa``), which equals the parser-derived listing
       product (it round-trips its connector_id).
    2. Ingesting under exactly that ``--product`` persists rows under
       ``vcfa`` and yields a connector the dispatch/query surface resolves
       (``connector_exists`` True) — no reconciliation hop needed.
    """
    import re
    from unittest.mock import AsyncMock

    from meho_backplane.connectors.registry import _eager_import_connectors
    from meho_backplane.db.engine import get_sessionmaker
    from meho_backplane.db.models import EndpointDescriptor
    from meho_backplane.operations._lookup import connector_exists, parse_connector_id
    from meho_backplane.operations.ingest import register_ingested_operations
    from meho_backplane.operations.ingest.list_connectors import (
        _load_catalog_or_none,
        _maybe_build_class_only_item,
    )
    from meho_backplane.operations.ingest.schemas import EndpointDescriptorProto

    # Real connectors registered (the session-level baseline import is a
    # no-op when already populated; defensive against collection order).
    _eager_import_connectors()

    item = _maybe_build_class_only_item(
        registry_product="vcfa",
        registry_version="9.0",
        registry_impl_id="vcfa-rest",
        db_triples=set(),
        catalog=_load_catalog_or_none(),
    )
    assert item is not None
    assert item.state == "registered"
    # Post-#1814 the registry product equals the parser-derived listing
    # product — both are the short, dispatch-canonical ``vcfa``.
    assert item.product == "vcfa"
    assert item.next_step is not None
    verb = item.next_step.verb
    match = re.search(r"--product (\S+)", verb)
    assert match is not None, f"verb has no --product flag: {verb!r}"
    verb_product = match.group(1)
    assert verb_product == "vcfa", (
        f"next_step.verb emits --product {verb_product!r}; expected the "
        f"registry product 'vcfa' (the realigned, round-tripping token). "
        f"Full verb: {verb!r}"
    )

    # Round-trip: ingest under the verb's --product and assert the rows
    # persist under the dispatch-canonical key and dispatch.
    stub = AsyncMock()
    stub.encode_one.return_value = [0.25] * 384
    stub.encode.return_value = [[0.25] * 384]
    stub.dimension = 384
    result = await register_ingested_operations(
        product=verb_product,  # exactly what the verb told the operator to use
        version="9.0",
        impl_id="vcfa-rest",
        spec_source="vcfa.yaml",
        operations=[
            EndpointDescriptorProto(
                op_id="GET:/iaas/api/about",
                method="GET",
                path="/iaas/api/about",
                summary="about",
                description="appliance version",
                tags=["vcfa"],
                parameter_schema={"type": "object", "properties": {}},
                response_schema={"type": "object"},
                safety_level="safe",
                requires_approval=False,
            )
        ],
        embedding_service=stub,
    )
    assert result.inserted_count == 1

    sessionmaker = get_sessionmaker()
    async with sessionmaker() as fresh:
        rows = (await fresh.execute(select(EndpointDescriptor))).scalars().all()
    assert rows and rows[0].product == "vcfa"

    probe_product, probe_version, probe_impl_id = parse_connector_id(item.connector_id)
    exists = await connector_exists(
        tenant_id=uuid.uuid4(),
        product=probe_product,
        version=probe_version,
        impl_id=probe_impl_id,
    )
    assert exists is True, "verb round-trip did not yield a dispatchable connector"
