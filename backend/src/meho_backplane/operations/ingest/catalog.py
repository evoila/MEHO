# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

# code-quality-allow: file-size — one cohesive catalog module (the
# ConnectorSpecEntry schema + its loaders + the boot-time registry/artifact
# validators); already over the line-count limit on origin/main. Splitting it
# would fragment a single reviewed artifact with no clean responsibility
# boundary. Pre-existing; later changes add the declarative op-allowlist and
# safety-overlay fields + their lookup helpers.

"""Curated connector-spec catalog (Goal #214 raw-REST ingest on-ramp; #743).

The catalog maps ``(product, version)`` to the recommended OpenAPI spec
source(s) plus the registered connector class that covers the version
label. It is the operator on-ramp for the generic-ingestion half of the
two-layer connector model: instead of knowing where a vendor hosts its
spec and which connector class covers which version, an operator (or the
``meho connector catalog list`` / ``ingest --catalog`` CLI verbs in #915)
resolves an entry from here.

**Where the data lives.** The data file ships as *package data* next to
this loader (:data:`_CATALOG_RESOURCE`) rather than at the repo-root
``docs/connector-specs/catalog.yaml`` path the Task originally named. The
backend image build context is ``backend/`` and the wheel only packages
``src/meho_backplane``, so a repo-root ``docs/`` file is absent at
runtime; colocating the YAML with its loader and resolving it through
:func:`importlib.resources.files` is the same pattern the Alembic config
uses (:func:`meho_backplane.db.migrations.find_alembic_ini`) and the only
shape that survives into a deployed container. ``docs/cross-repo/
connector-catalog.md`` is the operator-facing pointer.

**Two validation layers.**

* :func:`load_catalog` (called at backplane startup) parses the YAML and
  runs Pydantic schema validation -- unknown fields, a non-PEP-440
  ``spec_info_version``, an unparseable
  ``spec_info_versions_compatible`` pattern, a duplicate
  ``(product, version)``, or malformed YAML crash startup (and
  therefore CI's app-boot smoke). It does not touch the connector
  registry, so it is safe to run inside the lifespan regardless of
  import-cache state.
* :func:`validate_catalog_registry_coverage` cross-checks every entry
  against :func:`~meho_backplane.connectors.registry.all_connectors_v2`
  on two axes:

  - **Class presence** (#743 criterion (b)) — the
    ``requires_connector_class`` resolves to a registered connector class.
  - **Triple registration** (G3.11-T10 #1253) — the ``(product, version,
    impl_id)`` triple itself has an entry in the v2 registry table.
    T8 #1242 surfaced this gap: T1 #1221 registered ``("gh", "3",
    "gh-rest")`` while T3 #1223 wrote the catalog row as ``version: v3``;
    the class-presence check passed because ``GitHubRestConnector`` was
    registered (under a different version key), and the drift only
    surfaced at first dispatch. The triple check catches the class of
    bug at boot / CI time.

  Failure raises :class:`CatalogError` with a ``catalog_registry_triple
  _mismatch:`` (or ``unregistered connector class``) code prefix per
  the G0.14-T11 #1141 error-message-shape convention. At chassis
  startup the lifespan calls this after :func:`_eager_import_connectors`
  has populated the registry, so any mismatch fails the boot rather
  than the first ``POST /api/v1/operations/call``. The same call from
  the test suite exercises the synthetic-drift unit test and the
  shipped-catalog self-test.

**Rows from connector packages.** A connector package (a wheel that adds
a folder under ``meho_backplane/connectors/``) can bring catalog rows of
its own: the ``__init__`` of its folder calls
:func:`register_connector_catalog` (a connector kit name) with the name
of a YAML file in that folder. The file has the same ``entries`` shape as
``catalog.yaml``. :func:`load_catalog` reads it with the built-in file and
checks the rows the same way, so a package row gets the same start-up
guards, the same ``ingest --catalog`` path and the same safety overlay as
a built-in row. The ``spec_resource`` and ``profile_resource`` of a
package row name files in the package's own folder, not in MEHO's
resource packages; :func:`load_entry_spec` and :func:`load_entry_profile`
read from the right place for either kind of row.
"""

from __future__ import annotations

import difflib
import functools
import re
from fnmatch import fnmatchcase
from importlib import resources
from typing import Literal

import structlog
import yaml
from packaging.specifiers import InvalidSpecifier, SpecifierSet
from packaging.version import InvalidVersion, Version
from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    PrivateAttr,
    ValidationError,
    field_validator,
)

from meho_backplane.input_refusal import refusal_text
from meho_backplane.operations.ingest.declared_attributes import AttributesOverlayEntry
from meho_backplane.operations.ingest.schemas import SafetyLevel

_log = structlog.get_logger(__name__)

#: Declarative classifier for whether the catalog row's upstream URL(s)
#: can drive a ``meho connector ingest --catalog <product>/<version>``
#: invocation end-to-end. ``"supported"`` (the default) — the upstream
#: serves an OpenAPI spec directly, the catalog path works as advertised.
#: ``"spec-only"`` — the upstream is an HTML developer-portal landing page
#: (Broadcom Developer Portal for the VCF family) or an appliance-served
#: fqdn-templated URL (NSX manager) that the catalog can't dereference
#: server-side. Operators must fetch the spec themselves and pass it via
#: the explicit-quadruple ``--spec`` shape.
CatalogIngestSupport = Literal["supported", "spec-only"]

#: Package + resource name of the catalog YAML shipped as package data.
_CATALOG_PACKAGE = "meho_backplane.operations.ingest"
_CATALOG_RESOURCE = "catalog.yaml"

#: The catalog files that connector packages bring: the dotted name of the
#: package's connector folder -> the file name in that folder. Filled by
#: :func:`register_connector_catalog` when MEHO imports the folder, read by
#: :func:`load_catalog`.
_PACKAGE_CATALOGS: dict[str, str] = {}

#: The dotted name of a connector folder: one package directly under
#: ``meho_backplane.connectors``. A connector wheel may write only there.
_CONNECTOR_FOLDER_RE = re.compile(r"^meho_backplane\.connectors\.[A-Za-z_][A-Za-z0-9_]*$")

#: Package holding MEHO-authored OpenAPI specs shipped as package data
#: (one ``.yaml`` / ``.json`` per :attr:`ConnectorSpecEntry.spec_resource`).
#: Resolved via :func:`importlib.resources.files`. The directory lives
#: inside the package tree, so hatch's ``packages`` glob collects its data
#: files into the wheel; ``backend/pyproject.toml``'s
#: ``[tool.hatch.build.targets.wheel].artifacts`` lists the ``.yaml`` /
#: ``.json`` globs to make that non-``.py`` inclusion explicit so it
#: survives into a deployed container (#1964 T1).
SPEC_RESOURCE_PACKAGE = "meho_backplane.operations.ingest.specs"

#: Package holding MEHO-authored :class:`~meho_backplane.connectors.profile.ExecutionProfile`
#: documents shipped as package data (one per
#: :attr:`ConnectorSpecEntry.profile_resource`). Same in-package
#: ``artifacts``-based wheel inclusion + ``importlib.resources`` resolution
#: as :data:`SPEC_RESOURCE_PACKAGE`.
PROFILE_RESOURCE_PACKAGE = "meho_backplane.connectors.profiles"

#: A SHA-256 digest is 64 lowercase hex characters.
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")

#: Glob form for ``spec_info_versions_compatible`` entries — one or more
#: integer release segments followed by one or more trailing ``x``
#: wildcards. ``"1.x"`` / ``"1.x.x"`` / ``"9.0.x"`` all match; ``"x"``,
#: ``"1.x.y"``, ``"1.2"`` do not. The translation to a PEP 440 specifier
#: lives in :func:`_compatibility_pattern_to_specifier`.
_COMPAT_GLOB_RE = re.compile(r"^\d+(?:\.\d+)*(?:\.x)+$")


def _safe_resource_name(value: str, what: str) -> str:
    """Return *value* stripped, or raise ``ValueError`` unless it is one safe path segment.

    A resource name is joined onto a package root with
    :func:`importlib.resources.files(...).joinpath`. A separator or a ``..``
    segment could leave that root, so the name must be one plain segment.
    """
    normalized = value.strip()
    if not normalized:
        raise ValueError(f"{what} must not be blank")
    if "/" in normalized or "\\" in normalized or ".." in normalized:
        raise ValueError(
            f"{what} {normalized!r} must be a single resource name with no path "
            "separators or '..' segments"
        )
    return normalized


class CatalogError(RuntimeError):
    """Raised when the connector-spec catalog is malformed or incoherent.

    Carries a human-readable remediation message; raised at startup (parse
    failure) and by :func:`validate_catalog_registry_coverage` (registry
    mismatch).
    """


def _compatibility_pattern_to_specifier(pattern: str) -> SpecifierSet:
    """Translate one ``spec_info_versions_compatible`` entry to a PEP 440 specifier.

    Two accepted shapes:

    * **Glob** — one or more integer release segments followed by one
      or more trailing ``x`` wildcards (``"1.x"``, ``"1.x.x"``,
      ``"9.0.x"``). The leading numeric segments fix that prefix; every
      ``.x`` widens the band by one release-tuple level. ``"1.x"``
      means "any 1.*"; ``"9.0.x"`` means "any 9.0.*". The translation
      mirrors PEP 440's ``~=`` semantics so the resulting specifier
      reuses the well-tested ``packaging`` matcher rather than rolling
      a custom comparator.
    * **PEP 440 specifier set** — operators can pass the canonical
      form directly (``">=1.0,<2.0"``, ``"~=1.4"``). Accepted verbatim
      via :class:`packaging.specifiers.SpecifierSet`.

    Raises :class:`ValueError` for any shape we can't decode. The two
    branches both surface as one validation error from the field
    validator, so the operator sees one consistent
    ``ValidationError`` per malformed pattern regardless of which
    shape they intended.
    """
    pattern = pattern.strip()
    if not pattern:
        raise ValueError("spec_info_versions_compatible entries must not be blank")
    if _COMPAT_GLOB_RE.fullmatch(pattern):
        # Strip the trailing ``.x`` segments; the remaining prefix is the
        # fixed lower bound. ``"1.x.x"`` → prefix ``("1",)``; ``"9.0.x"``
        # → prefix ``("9", "0")``. The upper bound bumps the last fixed
        # segment by one (e.g. ``"1"`` → ``"<2"``, ``"9.0"`` → ``"<9.1"``)
        # so a pattern with N fixed segments lets all releases under
        # that band through.
        segments = pattern.split(".")
        prefix: list[str] = []
        for seg in segments:
            if seg == "x":
                break
            prefix.append(seg)
        if not prefix:
            # _COMPAT_GLOB_RE already rules this out, but keep the
            # invariant explicit for a future regex relax.
            raise ValueError(
                f"spec_info_versions_compatible pattern {pattern!r} must fix at least one segment"
            )
        lower = ".".join(prefix)
        upper_segments = [*prefix[:-1], str(int(prefix[-1]) + 1)]
        upper = ".".join(upper_segments)
        return SpecifierSet(f">={lower},<{upper}")
    try:
        return SpecifierSet(pattern)
    except InvalidSpecifier as exc:
        raise ValueError(
            f"spec_info_versions_compatible entry {pattern!r} is neither a glob "
            "(e.g. '1.x', '9.0.x') nor a valid PEP 440 specifier set "
            "(e.g. '>=1.0,<2.0')"
        ) from exc


def info_version_matches_compatibility(info_version: str, patterns: tuple[str, ...]) -> bool:
    """Return ``True`` when ``info_version`` matches any compatibility pattern.

    The patterns must already have passed
    :func:`_compatibility_pattern_to_specifier` validation at catalog
    parse time (the field validator guarantees this for shipped
    entries; synthetic test callers can rely on the same invariant).
    A non-PEP-440 ``info_version`` returns ``False`` — the
    compatibility check is opt-in PEP 440 by design and other version
    schemes fall back to the verbatim/major-band classifier.
    """
    try:
        version = Version(info_version)
    except InvalidVersion:
        return False
    for pattern in patterns:
        try:
            specifier = _compatibility_pattern_to_specifier(pattern)
        except ValueError:
            continue
        if version in specifier:
            return True
    return False


class OpAllowlistEntry(BaseModel):
    """One ``(method, path)`` an ingested connector's op set is closed to.

    Declarative half of the per-product ingest op allowlist (security
    review T3-F01). A catalog row that declares
    :attr:`ConnectorSpecEntry.op_allowlist` names the *exact* operations
    that may persist from an ingest of that product; every other parsed
    operation is dropped before persistence (see
    :mod:`meho_backplane.operations.ingest.op_allowlist`), so a connector
    whose design invariant is "closed to these N ops" is enforced in code,
    not by operator discipline. The pair is normalised the same way the
    ingest filter keys a parsed operation: ``method`` upper-cased, ``path``
    the verbatim spec path template (query string already stripped).
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    method: str = Field(min_length=1, max_length=16)
    path: str = Field(min_length=1, max_length=512)

    @field_validator("method")
    @classmethod
    def _method_upper(cls, value: str) -> str:
        normalized = value.strip().upper()
        if not normalized:
            raise ValueError("op_allowlist method must not be blank")
        return normalized

    @field_validator("path")
    @classmethod
    def _path_is_absolute(cls, value: str) -> str:
        normalized = value.strip()
        if not normalized:
            raise ValueError("op_allowlist path must not be blank")
        if not normalized.startswith("/"):
            raise ValueError(f"op_allowlist path {normalized!r} must start with '/'")
        return normalized

    @property
    def key(self) -> tuple[str, str]:
        """The ``(METHOD, path)`` tuple the ingest filter matches against."""
        return (self.method, self.path)


class SafetyOverlayEntry(BaseModel):
    """One catalog rule that raises the safety of matching ingested ops.

    A catalog row that declares :attr:`ConnectorSpecEntry.safety_overlay`
    lets an operator raise the safety level and turn on approval for
    chosen operations of that spec, without changing the ingest code.
    ``method`` is matched exactly (upper-cased). ``path`` is a
    shell-style glob matched case-sensitively against the spec path
    template with any query string removed; ``*`` also matches ``/``.
    The rule only ever raises: it never lowers a stricter level and never
    clears an approval requirement (see
    :func:`meho_backplane.operations.ingest.safety_floors.apply_safety_floor`).
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    method: str = Field(min_length=1, max_length=16)
    path: str = Field(min_length=1, max_length=512)
    safety_level: SafetyLevel
    requires_approval: bool = False

    @field_validator("method")
    @classmethod
    def _method_upper(cls, value: str) -> str:
        normalized = value.strip().upper()
        if not normalized:
            raise ValueError("safety_overlay method must not be blank")
        return normalized

    @field_validator("path")
    @classmethod
    def _path_is_absolute(cls, value: str) -> str:
        normalized = value.strip()
        if not normalized.startswith("/"):
            raise ValueError(f"safety_overlay path {normalized!r} must start with '/'")
        return normalized

    def matches(self, method: str, path: str) -> bool:
        """Return whether this rule covers the ``(method, path)`` of a parsed op."""
        return method.upper() == self.method and fnmatchcase(path.split("?", 1)[0], self.path)


class ConnectorSpecEntry(BaseModel):
    """One curated ``(product, version)`` -> spec-source mapping.

    ``upstream is None`` marks a typed connector with no ingestable spec;
    the CLI's ``ingest --catalog`` path (#915) refuses such an entry rather
    than POSTing an empty ``specs`` list.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    #: The connector folder (dotted name) whose catalog file brought this
    #: row, or ``None`` for a row of MEHO's own ``catalog.yaml``. Set by
    #: :func:`parse_catalog`, never from the YAML. Not on the wire.
    _source_package: str | None = PrivateAttr(default=None)

    product: str = Field(min_length=1, max_length=64)
    version: str = Field(min_length=1, max_length=64)
    impl_id: str = Field(min_length=1, max_length=128)
    requires_connector_class: str = Field(min_length=1, max_length=128)
    upstream: tuple[str, ...] | None = None
    spec_info_version: str | None = Field(default=None, max_length=64)
    #: Opt-in compatibility range the validator widens against. The
    #: catalog row keeps its operator-facing ``version`` label (a
    #: product-line name like ``"3"`` for GitHub REST API v3 or
    #: ``"9.0"`` for vCenter 9.0); the spec's actual ``info.version``
    #: floats inside the band declared here. Each entry is either a
    #: glob (``"1.x"`` / ``"9.0.x"``) or a PEP 440 specifier set
    #: (``">=1.0,<2.0"``) — see
    #: :func:`_compatibility_pattern_to_specifier`. ``None`` means
    #: "no opt-in"; the validator falls back to the verbatim /
    #: major-band classifier in :mod:`pipeline`.
    #:
    #: G0.16-T5 (#1307): the ``gh/3`` row uses this opt-in because
    #: GitHub's ``info.version`` documents the OpenAPI description's
    #: own version (currently ``1.1.4``, regenerated daily on
    #: ``main``) — orthogonal to the ``v3`` product-line label
    #: github.com calls the API. Without the opt-in, every upstream
    #: bump breaks ingest until an operator hand-edits the catalog.
    #:
    #: G0.16-T6 Finding H (#1312) — same field is now used by the
    #: vmware catalog row to declare its ``"9.0.x"`` band so the
    #: catalog and explicit-quadruple ingest shapes converge on
    #: a single ``connector_id``.
    spec_info_versions_compatible: tuple[str, ...] | None = None
    sha256: str | None = Field(default=None, max_length=64)
    #: Resource name of a MEHO-authored OpenAPI spec shipped as package
    #: data under :data:`SPEC_RESOURCE_PACKAGE`. When set, the catalog-
    #: driven ingest route loads the bytes via ``importlib.resources``
    #: and fills :class:`~meho_backplane.operations.ingest.api_schemas.SpecSource.content`
    #: directly, bypassing the ``upstream`` fetch — the on-ramp for
    #: products whose ``upstream`` is an HTML developer portal or an
    #: fqdn-templated appliance URL the backend can't dereference
    #: (vmware/sddc; #1964). The bytes are dry-run-parsed at startup by
    #: :func:`validate_shipped_artifacts` with the same
    #: :func:`~meho_backplane.operations.ingest.openapi.parse_openapi`
    #: the live ingest uses, so a malformed shipped spec crashes boot
    #: (and CI's app-boot smoke) rather than 500-ing a ``--catalog``
    #: ingest. ``None`` keeps the historical fetch-from-``upstream``
    #: behaviour.
    spec_resource: str | None = Field(default=None, min_length=1, max_length=256)
    #: Resource name of a MEHO-authored
    #: :class:`~meho_backplane.connectors.profile.ExecutionProfile`
    #: shipped as package data under :data:`PROFILE_RESOURCE_PACKAGE`. A
    #: profile-backed row pairs a shipped spec with a reviewed
    #: declarative auth/pagination profile so an ingested REST connector
    #: dispatches through
    #: :class:`~meho_backplane.connectors.profiled.ProfiledRestConnector`
    #: without a hand-coded ``auth_headers`` (Initiative #1965). The
    #: shipped profile is dry-run-parsed + scheme-validated at startup by
    #: :func:`validate_shipped_artifacts` (the same
    #: :func:`~meho_backplane.connectors.profile.validate_execution_profile`
    #: boot guard). Because the synthesised ``ProfiledRestConnector``
    #: subclass a profile-backed row covers need not pre-exist in the
    #: v2 registry, :func:`validate_catalog_registry_coverage` exempts a
    #: row carrying ``profile_resource`` from the class-presence
    #: assertion (see that function's docstring). ``None`` keeps the
    #: typed-/generic-connector contract unchanged.
    profile_resource: str | None = Field(default=None, min_length=1, max_length=256)
    notes: str = Field(default="", max_length=2048)
    #: Whether the catalog row's ``upstream`` URL(s) can drive
    #: ``meho connector ingest --catalog`` end-to-end. Defaults to
    #: ``"supported"`` for backwards compatibility with every
    #: pre-G0.18-T8 row -- the validator already rejects malformed shapes
    #: at parse time. Rows whose upstream is an HTML developer-portal
    #: landing page (Broadcom for vmware/sddc-manager) or an
    #: fqdn-templated appliance URL (NSX) must set ``"spec-only"`` so
    #: ``GET /api/v1/connectors`` emits a ``next_step`` hint pointing
    #: at ``--spec`` instead of over-promising ``--catalog`` --
    #: G0.18-T8 (#1361) / RDC #789 N8.
    #:
    #: The route's ``_reject_unusable_entry`` 422 branches
    #: (``catalog_entry_typed_connector``,
    #: ``catalog_entry_templated_upstream``, plus the
    #: ``UpstreamNotSpecError`` path that surfaces
    #: ``catalog_entry_upstream_not_spec``) are unchanged; this field
    #: is the declarative source of truth the listing's ``next_step``
    #: emitter reads, not a new validation gate. Operators who ignore
    #: the hint and POST a ``--catalog`` body anyway still hit the
    #: existing structured 422s.
    catalog_ingest: CatalogIngestSupport = "supported"
    #: Declarative per-product ingest op allowlist (security review T3-F01).
    #: When set, the ingest path persists **only** the operations whose
    #: ``(method, path)`` matches an entry here; every other parsed operation
    #: is dropped before persistence (never staged, so a subsequent
    #: ``enable_connector`` cascade cannot reach it) by
    #: :func:`meho_backplane.operations.ingest.op_allowlist.apply_op_allowlist`,
    #: and the ingest result carries the dropped count + list. This enforces
    #: a connector whose op set is closed to a fixed list in code, declared in
    #: data — not by operator discipline. ``None`` (the default) keeps the
    #: historical behaviour: every parsed op is persisted (staged / disabled).
    #: Generic: any catalog product MAY declare an allowlist. The
    #: ``mehoauto`` row uses it to guarantee only launch / validate / gate
    #: persist even when the operator ingests the add-on's full
    #: ``/openapi.json``; a drift guard keeps it consistent with the
    #: connector-owned safety floor's pinned keys
    #: (``connectors/meho_automation/ingest_safety.py``).
    op_allowlist: tuple[OpAllowlistEntry, ...] | None = None
    #: Declarative per-spec safety overlay. Each entry raises the
    #: ``safety_level`` and can turn on ``requires_approval`` for the
    #: ingested ops it matches. It is applied at ingest, after any
    #: connector-owned safety floor, and it only ever raises. Rows that
    #: were ingested before the overlay changed keep their old values
    #: until the next ingest of the connector. ``None`` (the default)
    #: means no overlay.
    safety_overlay: tuple[SafetyOverlayEntry, ...] | None = None
    #: Declared attributes of imported operations. Each entry names one
    #: operation by its exact ``(method, path)`` and gives all nine
    #: attributes. At import the named row gets them, and a group whose
    #: imported operations are all named counts as confirmed by the pack
    #: (:mod:`~meho_backplane.operations.ingest.group_attributes`). ``None``
    #: (the default) means no overlay. MEHO reads it at import only; the
    #: catalog answer (REST, CLI) does not show it.
    attributes_overlay: tuple[AttributesOverlayEntry, ...] | None = Field(
        default=None, exclude=True
    )

    @field_validator("product", "version", "impl_id", "requires_connector_class")
    @classmethod
    def _strip_required_identifier(cls, value: str) -> str:
        normalized = value.strip()
        if not normalized:
            raise ValueError("identifier must not be blank or whitespace-only")
        return normalized

    @field_validator("spec_info_version")
    @classmethod
    def _spec_info_version_is_pep440(cls, value: str | None) -> str | None:
        if value is None:
            return value
        try:
            Version(value)
        except InvalidVersion as exc:
            raise ValueError(f"spec_info_version {value!r} is not a valid PEP 440 version") from exc
        return value

    @field_validator("sha256")
    @classmethod
    def _sha256_is_hex_digest(cls, value: str | None) -> str | None:
        if value is None:
            return value
        if not _SHA256_RE.fullmatch(value):
            raise ValueError("sha256 must be 64 lowercase hex characters")
        return value

    @field_validator("spec_info_versions_compatible")
    @classmethod
    def _compatibility_patterns_are_parseable(
        cls, value: tuple[str, ...] | None
    ) -> tuple[str, ...] | None:
        if value is None:
            return value
        if not value:
            raise ValueError(
                "spec_info_versions_compatible must be null (no opt-in) or a non-empty list"
            )
        normalized: list[str] = []
        for raw_pattern in value:
            pattern = raw_pattern.strip()
            # Eagerly compile each entry so a malformed pattern crashes
            # the startup parse (T11 fail-loud-early) rather than
            # surfacing only when an ingest happens to use this row.
            _compatibility_pattern_to_specifier(pattern)
            normalized.append(pattern)
        return tuple(normalized)

    @property
    def source_package(self) -> str | None:
        """The connector folder whose catalog file brought this row; ``None`` when built in."""
        return self._source_package

    @field_validator("spec_resource", "profile_resource")
    @classmethod
    def _resource_name_is_safe(cls, value: str | None) -> str | None:
        """Reject blank / path-traversing shipped-resource names.

        Shipped specs / profiles are addressed by a bare resource name
        joined onto a fixed package root via
        :func:`importlib.resources.files(...).joinpath`. A name carrying
        a path separator or ``..`` could escape that root, so the
        validator pins each value to a single path segment at parse time
        (the same fail-loud-early posture as the compatibility-pattern
        validator). ``None`` is the no-resource default.
        """
        if value is None:
            return value
        return _safe_resource_name(value, "spec_resource / profile_resource")

    @field_validator("upstream")
    @classmethod
    def _upstream_entries_nonempty(cls, value: tuple[str, ...] | None) -> tuple[str, ...] | None:
        if value is None:
            return value
        if not value:
            raise ValueError("upstream must be null (typed connector) or a non-empty URL list")
        normalized = tuple(url.strip() for url in value)
        if any(not url for url in normalized):
            raise ValueError("upstream URLs must be non-empty")
        return normalized

    @field_validator("op_allowlist")
    @classmethod
    def _op_allowlist_nonempty_unique(
        cls, value: tuple[OpAllowlistEntry, ...] | None
    ) -> tuple[OpAllowlistEntry, ...] | None:
        """A declared allowlist must be non-empty and unique on ``(method, path)``.

        ``None`` is the no-allowlist default. An **empty** list is rejected
        rather than silently treated as "drop everything": a product that
        declares an allowlist must name at least one op, so a typo that
        produced an empty list fails loud at parse time (the same
        fail-loud-early posture as the compatibility-pattern validator)
        instead of quietly persisting zero ops on every ingest.
        """
        if value is None:
            return value
        if not value:
            raise ValueError("op_allowlist must be null (no allowlist) or a non-empty list")
        keys = [entry.key for entry in value]
        if len(set(keys)) != len(keys):
            raise ValueError("op_allowlist entries must be unique on (method, path)")
        return value

    @field_validator("safety_overlay")
    @classmethod
    def _safety_overlay_nonempty_unique(
        cls, value: tuple[SafetyOverlayEntry, ...] | None
    ) -> tuple[SafetyOverlayEntry, ...] | None:
        """A declared overlay must be non-empty and unique on ``(method, path)``."""
        if value is None:
            return value
        if not value:
            raise ValueError("safety_overlay must be null (no overlay) or a non-empty list")
        keys = [(entry.method, entry.path) for entry in value]
        if len(set(keys)) != len(keys):
            raise ValueError("safety_overlay entries must be unique on (method, path)")
        return value

    @field_validator("attributes_overlay")
    @classmethod
    def _attributes_overlay_nonempty_unique(
        cls, value: tuple[AttributesOverlayEntry, ...] | None
    ) -> tuple[AttributesOverlayEntry, ...] | None:
        """A declared overlay must be non-empty and unique on ``(method, path)``."""
        if value is None:
            return value
        if not value:
            raise ValueError("attributes_overlay must be null (no overlay) or a non-empty list")
        keys = [entry.key for entry in value]
        if len(set(keys)) != len(keys):
            raise ValueError("attributes_overlay entries must be unique on (method, path)")
        return value


class ConnectorSpecCatalog(BaseModel):
    """The full catalog: a list of entries with a unique ``(product, version)``."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    entries: tuple[ConnectorSpecEntry, ...] = Field(min_length=1)

    @field_validator("entries")
    @classmethod
    def _product_version_unique(
        cls, entries: tuple[ConnectorSpecEntry, ...]
    ) -> tuple[ConnectorSpecEntry, ...]:
        seen: set[tuple[str, str]] = set()
        for entry in entries:
            key = (entry.product, entry.version)
            if key in seen:
                raise ValueError(f"duplicate catalog entry for product/version {key}")
            seen.add(key)
        return entries

    def get(self, product: str, version: str) -> ConnectorSpecEntry | None:
        """Return the entry for ``(product, version)`` or ``None``."""
        for entry in self.entries:
            if entry.product == product and entry.version == version:
                return entry
        return None


class CatalogListResponse(BaseModel):
    """Wire envelope for ``GET /api/v1/connectors/catalog``.

    Wrapped in ``catalog`` (not a bare list) so future paging fields can
    land non-breakingly, mirroring the ``GET /`` list shape. Used as the
    route's ``response_model`` so the OpenAPI contract explicitly types
    the envelope + entry fields (rather than a free-form object map).
    """

    model_config = ConfigDict(frozen=True)

    catalog: tuple[ConnectorSpecEntry, ...]


def spec_info_version_matches_compatibility_specifier(
    info_version: str,
    specifier: str,
) -> bool:
    """Return ``True`` iff *info_version* matches the catalog *specifier*.

    G0.16-T6 Finding H (#1312) — companion to T5 (#1307). The
    catalog's ``spec_info_versions_compatible`` field declares which
    spec ``info.version`` strings the validator should accept under a
    catalog label whose ``version`` doesn't match the spec verbatim
    (per ``docs/codebase/api-shape-conventions.md`` §9). Two specifier
    shapes:

    * **Wildcard** (``"9.0.x"``) — release-tuple prefix match on the
      part before ``.x``. ``"9.0.x"`` matches any spec whose PEP 440
      release tuple starts with ``(9, 0, ...)`` (so ``9.0``, ``9.0.0``,
      ``9.0.0.0``, and ``9.0.3`` all match; ``9.1.0`` doesn't).
    * **Exact / prefix** (``"9.0.3"``) — bare PEP 440 version; matches
      the spec verbatim or via release-tuple prefix
      (``Version("9.0.3").release == (9, 0, 3)`` ⊆ a spec
      ``9.0.3.0``'s release ``(9, 0, 3, 0)``). Same semantics as
      :func:`_classify_version_match`'s "exact" band for non-wildcard
      labels.

    Returns ``False`` on PEP-440-unparseable input rather than raising
    — the catalog validator already enforces the specifier is
    well-formed at parse time, so any runtime PEP-440 failure here
    points at the spec, not the catalog, and ``False`` lets the
    caller fall through to the next specifier (or the structured
    ``spec_label_mismatch`` envelope).
    """
    try:
        spec_v = Version(info_version)
    except InvalidVersion:
        return False
    if specifier.endswith(".x"):
        prefix_str = specifier[: -len(".x")]
        try:
            prefix_v = Version(prefix_str)
        except InvalidVersion:
            return False
        return spec_v.release[: len(prefix_v.release)] == prefix_v.release
    try:
        bare_v = Version(specifier)
    except InvalidVersion:
        return False
    if spec_v == bare_v:
        return True
    return spec_v.release[: len(bare_v.release)] == bare_v.release


def parse_catalog(raw: str, *, package: str | None = None) -> ConnectorSpecCatalog:
    """Parse + schema-validate raw catalog YAML.

    *package* is the connector folder whose catalog file *raw* is; every
    row then reports it as :attr:`ConnectorSpecEntry.source_package`.
    ``None`` is MEHO's own catalog.

    Raises :class:`CatalogError` (never a bare ``yaml`` / ``pydantic``
    error) so callers get one remediation-bearing exception type.
    """
    try:
        data = yaml.safe_load(raw)
    except yaml.YAMLError as exc:
        raise CatalogError(f"connector-spec catalog is not valid YAML: {exc}") from exc
    if not isinstance(data, dict):
        raise CatalogError("connector-spec catalog must be a mapping with an 'entries' key")
    try:
        catalog = ConnectorSpecCatalog.model_validate(data)
    except ValidationError as exc:
        raise CatalogError(
            f"connector-spec catalog failed schema validation: {refusal_text(exc)}"
        ) from None
    if package is not None:
        for entry in catalog.entries:
            entry._source_package = package
    return catalog


def register_connector_catalog(package: str, resource: str = "catalog.yaml") -> None:
    """Bring the catalog rows of a connector package.

    A connector package calls this once, from the ``__init__`` of its
    connector folder, with that folder's dotted name (its ``__name__``,
    ``meho_backplane.connectors.<folder>``) and the name of a YAML file in
    the folder. The file has the same ``entries`` shape as MEHO's own
    ``catalog.yaml``: the ingest profile of a product and version, its
    shipped spec, and its safety overlay. The ``spec_resource`` and
    ``profile_resource`` of its rows name files in the same folder.

    MEHO reads the file when it loads the catalog at start and checks the
    rows like its own. So a package row has the same start-up guards, the
    same ``ingest --catalog`` path and the same safety overlay as a
    built-in row. The call itself reads nothing: a wrong file stops the
    start with a :class:`CatalogError` that names the package.

    Raises ``ValueError`` at once for a *package* that is not a connector
    folder, or a *resource* that is not one plain file name.
    """
    if not _CONNECTOR_FOLDER_RE.match(package):
        raise ValueError(
            f"register_connector_catalog: {package!r} is not a connector folder. Pass the "
            "__name__ of the folder's __init__, in the form meho_backplane.connectors.<folder>."
        )
    _PACKAGE_CATALOGS[package] = _safe_resource_name(resource, "the catalog file name")
    load_catalog.cache_clear()


def _load_package_catalog(package: str, resource: str) -> ConnectorSpecCatalog:
    """Read and parse the catalog file of one connector package."""
    try:
        raw = resources.files(package).joinpath(resource).read_text(encoding="utf-8")
    except (ModuleNotFoundError, FileNotFoundError, OSError) as exc:
        raise CatalogError(
            f"the connector package {package!r} names the catalog file {resource!r}, but MEHO "
            f"cannot read it: {type(exc).__name__}: {exc}. Put the file in the package's "
            "folder, or drop the register_connector_catalog call."
        ) from exc
    try:
        return parse_catalog(raw, package=package)
    except CatalogError as exc:
        raise CatalogError(
            f"the catalog file {resource!r} of the connector package {package!r} is not valid: "
            f"{exc}"
        ) from exc


@functools.lru_cache(maxsize=1)
def load_catalog() -> ConnectorSpecCatalog:
    """Load + validate the packaged catalog (cached for the process).

    Called once at backplane startup (a malformed catalog crashes the
    lifespan -> CI app-boot smoke fails) and reused by
    ``GET /api/v1/connectors/catalog``.

    The rows of every registered connector package
    (:func:`register_connector_catalog`) come after MEHO's own rows. A
    package row for a ``(product, version)`` that is already in the
    catalog, from MEHO or from another package, stops the start: the
    catalog has one row per product and version.
    """
    raw = resources.files(_CATALOG_PACKAGE).joinpath(_CATALOG_RESOURCE).read_text(encoding="utf-8")
    catalog = parse_catalog(raw)
    if not _PACKAGE_CATALOGS:
        return catalog
    entries = list(catalog.entries)
    owners = {(e.product, e.version): _CATALOG_PACKAGE for e in entries}
    for package, resource in sorted(_PACKAGE_CATALOGS.items()):
        package_catalog = _load_package_catalog(package, resource)
        for entry in package_catalog.entries:
            key = (entry.product, entry.version)
            if key in owners:
                raise CatalogError(
                    f"the catalog file {resource!r} of the connector package {package!r} has a "
                    f"row for product/version {key}, but the catalog already has one from "
                    f"{owners[key]!r}. The catalog has one row per product and version."
                )
            owners[key] = package
            entries.append(entry)
        _log.info(
            "catalog_package_rows_loaded",
            package=package,
            resource=resource,
            rows=[f"{e.product}/{e.version}" for e in package_catalog.entries],
        )
    return ConnectorSpecCatalog(entries=tuple(entries))


def _row_of_product_line(product: str, version: str) -> ConnectorSpecEntry | None:
    """The catalog row of *product* at *version*, or the row whose label *version* matches.

    Every connector name of the product gets it. A label matches a row's label
    when it starts with the same numbers (x stands for any number); when more
    than one row matches, the one with the most numbers wins
    (:func:`~meho_backplane.operations.ingest.version_labels.label_matches`).
    """
    from meho_backplane.operations.ingest.version_labels import label_matches

    catalog = load_catalog()
    entry = catalog.get(product, version)
    if entry is not None:
        return entry
    matches = [
        row
        for row in catalog.entries
        if row.product == product and label_matches(version, row.version)
    ]
    if not matches:
        return None
    return max(
        matches, key=lambda row: (sum(p != "x" for p in row.version.split(".")), row.version)
    )


def op_allowlist_for(product: str, version: str) -> frozenset[tuple[str, str]] | None:
    """Return the declared ``(METHOD, path)`` ingest allowlist for a product.

    Looks up the catalog row of *product* at *version* or in its line
    (:func:`_row_of_product_line`), for every connector name of the product:
    an allow list only takes operations away, like the safety overlay, so an
    import under another name of the product keeps it. Projects the row's
    :attr:`ConnectorSpecEntry.op_allowlist` to a frozen set of normalised
    ``(method, path)`` keys the ingest filter matches parsed operations
    against. Returns ``None`` when the product is not in the catalog or the
    row declares no allowlist — the caller reads ``None`` as "no allowlist,
    persist every op" (the historical behaviour, security review T3-F01).
    """
    entry = _row_of_product_line(product, version)
    if entry is None or entry.op_allowlist is None:
        return None
    return frozenset(op.key for op in entry.op_allowlist)


def safety_overlay_for(product: str, version: str) -> tuple[SafetyOverlayEntry, ...]:
    """Return the catalog safety overlay for *product* at *version* or in its line.

    Found by product and label for every connector name
    (:func:`_row_of_product_line`): an overlay only raises a level, so an
    import under another name of the same product keeps it. Only the
    attributes overlay follows the connector name. Returns an empty tuple
    when the product is not in the catalog or its row declares no overlay.
    """
    entry = _row_of_product_line(product, version)
    if entry is None or entry.safety_overlay is None:
        return ()
    return entry.safety_overlay


def attributes_overlay_for(
    product: str, version: str, *, impl_id: str
) -> dict[tuple[str, str], AttributesOverlayEntry]:
    """Return the catalog attributes overlay for ``(product, version)``, by ``(METHOD, path)``.

    The overlay describes the API of one implementation, so only the
    catalog row of the connector name *impl_id* gives it. Returns an empty
    mapping when the product is not in the catalog, the row is of another
    connector name, or the row declares no overlay.
    """
    entry = load_catalog().get(product, version)
    if entry is None or entry.impl_id != impl_id or entry.attributes_overlay is None:
        return {}
    return {item.key: item for item in entry.attributes_overlay}


def _where_to_put(package: str, builtin_package: str, builtin_dir: str) -> str:
    """Say where a missing resource of *package* belongs, for an error message."""
    if package == builtin_package:
        return (
            f"Add the file to {builtin_dir} (in-package, so the wheel collects it; listed in "
            "pyproject.toml's [tool.hatch.build.targets.wheel].artifacts)"
        )
    return f"Add the file to the folder of the connector package {package!r}"


def load_spec_resource(spec_resource: str, *, package: str = SPEC_RESOURCE_PACKAGE) -> str:
    """Read a shipped OpenAPI spec from package data, returning its text.

    Resolves *spec_resource* (a bare resource name, validated to carry no
    path separators at catalog parse time) against *package* via
    :func:`importlib.resources.files`, the same wheel-and-source-portable
    shape :func:`load_catalog` uses. *package* is
    :data:`SPEC_RESOURCE_PACKAGE` for a row of MEHO's own catalog, and the
    connector folder for a row a connector package brought
    (:func:`load_entry_spec` picks the right one). The returned text is
    handed to
    :class:`~meho_backplane.operations.ingest.api_schemas.SpecSource.content`
    so the ingest pipeline uses it verbatim (size-capped, no fetch, no
    address check — the bytes are package data, not a remote URL).

    Raises :class:`CatalogError` (never a bare ``FileNotFoundError``) so
    callers get one remediation-bearing exception type, naming the
    missing resource and the package it was looked up under.
    """
    try:
        return resources.files(package).joinpath(spec_resource).read_text(encoding="utf-8")
    except (ModuleNotFoundError, FileNotFoundError, OSError) as exc:
        where = _where_to_put(
            package, SPEC_RESOURCE_PACKAGE, "backend/src/meho_backplane/operations/ingest/specs/"
        )
        raise CatalogError(
            f"shipped spec resource {spec_resource!r} not found under {package!r}; the "
            f"catalog row names a spec_resource that is not packaged. {where} or drop "
            "spec_resource from the row."
        ) from exc


def load_profile_resource(profile_resource: str, *, package: str = PROFILE_RESOURCE_PACKAGE) -> str:
    """Read a shipped ExecutionProfile document from package data.

    Companion to :func:`load_spec_resource`; resolves *profile_resource*
    against *package* (:data:`PROFILE_RESOURCE_PACKAGE` for MEHO's own
    rows, the connector folder for a package row; see
    :func:`load_entry_profile`). Returns the raw YAML/JSON text; the caller
    (the boot-time validator and, later, the profiled subclass registrar)
    parses it into an
    :class:`~meho_backplane.connectors.profile.ExecutionProfile`.

    Raises :class:`CatalogError` on a missing resource.
    """
    try:
        return resources.files(package).joinpath(profile_resource).read_text(encoding="utf-8")
    except (ModuleNotFoundError, FileNotFoundError, OSError) as exc:
        where = _where_to_put(
            package, PROFILE_RESOURCE_PACKAGE, "backend/src/meho_backplane/connectors/profiles/"
        )
        raise CatalogError(
            f"shipped profile resource {profile_resource!r} not found under {package!r}; the "
            f"catalog row names a profile_resource that is not packaged. {where} or drop "
            "profile_resource from the row."
        ) from exc


def load_entry_spec(entry: ConnectorSpecEntry) -> str:
    """Read the shipped spec of *entry* from where its row came from.

    A row of MEHO's own catalog keeps its spec under
    :data:`SPEC_RESOURCE_PACKAGE`; a row a connector package brought keeps
    it in the package's folder. The caller checks that
    ``entry.spec_resource`` is set.
    """
    assert entry.spec_resource is not None  # caller-guaranteed
    package = entry.source_package or SPEC_RESOURCE_PACKAGE
    return load_spec_resource(entry.spec_resource, package=package)


def load_entry_profile(entry: ConnectorSpecEntry) -> str:
    """Read the shipped profile of *entry* from where its row came from.

    Companion to :func:`load_entry_spec`: :data:`PROFILE_RESOURCE_PACKAGE`
    for a built-in row, the connector folder for a package row.
    """
    assert entry.profile_resource is not None  # caller-guaranteed
    package = entry.source_package or PROFILE_RESOURCE_PACKAGE
    return load_profile_resource(entry.profile_resource, package=package)


def _format_triple(product: str, version: str, impl_id: str) -> str:
    """Render a ``(product, version, impl_id)`` triple for error messages.

    A standalone helper so the unit test, the failure message, and the
    closest-match hint all render the same shape — drift between the
    three is itself a class of bug we're guarding against here.
    """
    return f"(product={product!r}, version={version!r}, impl_id={impl_id!r})"


def _closest_registered_triple(
    target_product: str,
    target_version: str,
    target_impl_id: str,
    registered_triples: list[tuple[str, str, str]],
) -> tuple[str, str, str] | None:
    """Return the closest registered triple to ``target`` (or ``None``).

    Used to populate the closest-match hint in the
    ``catalog_registry_triple_mismatch`` envelope so the operator can
    see *which field drifted*. The matching strategy is two-pass:

    1. **Prefer same product.** When the registry has at least one
       triple sharing the catalog row's ``product`` slug, return the
       closest among them (matched on the concatenated
       ``version|impl_id`` string). This is the T8 #1242 motivating
       case: catalog says ``("gh", "v3", "gh-rest")`` and registry has
       ``("gh", "3", "gh-rest")`` — same product, the version drifted.

    2. **Fall back to global closest.** No same-product match (e.g.
       the operator typo'd the product slug itself) → match against
       every registered triple's joined ``product|version|impl_id``
       string. Returns ``None`` only when the registry is empty.

    Why a hint rather than a fuzzy-resolution: detection only. The
    operator fixes the source of truth (catalog YAML or the
    ``register_connector_v2`` call); the validator never auto-patches.
    """
    if not registered_triples:
        return None

    same_product = [t for t in registered_triples if t[0] == target_product]
    if same_product:
        # Match on version|impl_id when the product agrees — this is the
        # T8 #1242 shape (version-string drift on the same product).
        target_tail = f"{target_version}|{target_impl_id}"
        candidates = {f"{v}|{i}": (p, v, i) for (p, v, i) in same_product}
        match = difflib.get_close_matches(target_tail, list(candidates), n=1, cutoff=0.0)
        if match:
            return candidates[match[0]]
        # `get_close_matches` returned nothing (very rare with cutoff=0.0;
        # only when `candidates` is empty, which `same_product` truthiness
        # already excluded). Fall through to global match.

    # No same-product entry, or no candidate beat the cutoff — match on
    # the full triple string against every registered entry.
    target_joined = f"{target_product}|{target_version}|{target_impl_id}"
    joined_to_triple = {f"{p}|{v}|{i}": (p, v, i) for (p, v, i) in registered_triples}
    match = difflib.get_close_matches(target_joined, list(joined_to_triple), n=1, cutoff=0.0)
    if match:
        return joined_to_triple[match[0]]
    return None


def validate_catalog_registry_coverage(catalog: ConnectorSpecCatalog | None = None) -> None:
    """Assert every catalog entry resolves cleanly against the v2 registry.

    Two axes are checked per the G3.11-T10 #1253 extension:

    * **Class presence** (#743 criterion (b)) —
      ``requires_connector_class`` resolves to a class in
      :func:`~meho_backplane.connectors.registry.all_connectors_v2`.
    * **Triple registration** (T10 #1253) — the row's ``(product,
      version, impl_id)`` triple is itself a key in
      :func:`all_connectors_v2`. This catches the T8 #1242 class of
      bug: a catalog/registry version-string drift that the
      class-only check missed (the class was registered, just under a
      different version key).

    **Profile-backed rows are exempt from both axes** (#1975): a row
    carrying a ``profile_resource`` covers a synthesised
    ``ProfiledRestConnector`` subclass materialised from the reviewed
    profile (T5 #1971) that need not pre-exist when this check runs.

    Failure raises :class:`CatalogError`. For the triple-mismatch
    branch, the message carries a ``catalog_registry_triple_mismatch:``
    code prefix and names the catalog triple plus the closest
    registered triple for the same product so the operator can see
    which field drifted, per the
    ``docs/codebase/error-message-shape.md`` convention.

    Imported lazily so this module stays import-light for the startup
    parse path.
    """
    from meho_backplane.connectors.registry import all_connectors_v2

    cat = catalog if catalog is not None else load_catalog()
    registry_v2 = all_connectors_v2()
    registered_class_names = {cls.__name__ for cls in registry_v2.values()}

    # Axis 1: class presence (#743 crit. b). Profile-backed rows (#1975)
    # are exempt — see the docstring.
    missing_classes = sorted(
        {
            e.requires_connector_class
            for e in cat.entries
            if e.profile_resource is None
            and e.requires_connector_class not in registered_class_names
        }
    )
    if missing_classes:
        raise CatalogError(
            "connector-spec catalog references unregistered connector class(es): "
            f"{missing_classes}; registered classes: {sorted(registered_class_names)}"
        )

    # Axis 2: triple registration (T10 #1253). Walk catalog rows; flag
    # any whose (product, version, impl_id) triple isn't in the v2
    # registry table. The two checks are layered (class first, then
    # triple) so a totally-missing class surfaces its specific code
    # rather than a triple miss that points at the wrong thing.
    registered_triples = sorted(registry_v2.keys())
    triple_mismatches: list[tuple[ConnectorSpecEntry, tuple[str, str, str] | None]] = []
    for entry in cat.entries:
        if entry.profile_resource is not None:
            continue  # #1975 exemption — see the docstring.
        triple = (entry.product, entry.version, entry.impl_id)
        if triple not in registry_v2:
            hint = _closest_registered_triple(
                entry.product, entry.version, entry.impl_id, registered_triples
            )
            triple_mismatches.append((entry, hint))

    if triple_mismatches:
        # Build the message in three clauses per the T11 convention:
        # (a) the offending values, (b) the closest-registered hint,
        # (c) the doc reference + remediation imperative.
        catalog_path = "backend/src/meho_backplane/operations/ingest/catalog.yaml"
        register_path = "connectors/<product>/__init__.py"
        details: list[str] = []
        for entry, hint in triple_mismatches:
            catalog_triple = _format_triple(entry.product, entry.version, entry.impl_id)
            if hint is not None:
                hint_str = _format_triple(*hint)
                details.append(
                    f"catalog row {catalog_triple}; closest registered triple: {hint_str}"
                )
            else:
                # Registry empty (rare; mostly test scaffolding) or no
                # close match found — still surface the catalog triple
                # and the full registered list so the operator has the
                # raw data to debug from.
                details.append(
                    f"catalog row {catalog_triple}; no close registered triple "
                    f"(registered triples: {registered_triples})"
                )
        joined = "; ".join(details)
        raise CatalogError(
            "catalog_registry_triple_mismatch: connector-spec catalog row(s) name a "
            f"(product, version, impl_id) triple not present in the v2 connector registry: "
            f"{joined}. Reconcile {catalog_path} with the matching "
            f"register_connector_v2(...) call in {register_path}. See "
            f"docs/codebase/error-message-shape.md for the envelope convention."
        )


def validate_shipped_artifacts(catalog: ConnectorSpecCatalog | None = None) -> None:
    """Dry-run-parse every shipped spec / profile a catalog row names.

    The fourth #1964-T1 boot guard (after the catalog parse, the
    registry-coverage cross-check, and the profile-scheme load): walk
    every catalog row, and for each ``spec_resource`` / ``profile_resource``
    it carries, read the bytes from package data and run them through the
    **same** parser the live ingest / dispatch path uses —
    :func:`~meho_backplane.operations.ingest.openapi.parse_openapi` for a
    spec, :class:`~meho_backplane.connectors.profile.ExecutionProfile`
    validation + :func:`~meho_backplane.connectors.profile.validate_execution_profile`
    for a profile. A malformed shipped artifact raises here and crashes
    the lifespan (CI's app-boot smoke fails) rather than 500-ing the
    first ``--catalog`` ingest that touches the row.

    Parsing a spec with the real parser — not a cheaper YAML/JSON
    well-formedness check — is deliberate: a spec that decodes but has no
    ``paths`` key, a non-3.0/3.1 version, or an unsupported ``$ref`` is
    exactly the class of "ships fine, fails at ingest" bug this guard
    exists to catch.

    Raises :class:`CatalogError` (wrapping the parser's own exception
    type) naming the row + resource so the operator sees which shipped
    artifact is malformed. Imports the spec / profile parsers lazily so
    this module stays import-light for the catalog-parse path.
    """
    from meho_backplane.connectors.profile import (
        ExecutionProfile,
        validate_execution_profile,
    )
    from meho_backplane.operations.ingest.openapi import parse_openapi

    cat = catalog if catalog is not None else load_catalog()
    for entry in cat.entries:
        row = _format_triple(entry.product, entry.version, entry.impl_id)
        if entry.source_package is not None:
            row += f" from the connector package {entry.source_package!r}"
        if entry.spec_resource is not None:
            content = load_entry_spec(entry)
            try:
                parse_openapi(
                    f"spec:{entry.spec_resource}",
                    spec_source=f"spec:{entry.spec_resource}",
                    content=content,
                )
            except Exception as exc:
                where = entry.source_package or (
                    "backend/src/meho_backplane/operations/ingest/specs/"
                )
                raise CatalogError(
                    f"shipped spec resource {entry.spec_resource!r} (catalog row {row}) "
                    f"failed dry-run parse with the ingest parser: "
                    f"{type(exc).__name__}: {exc}. Fix the spec under {where} or drop "
                    "spec_resource from the row."
                ) from exc
        if entry.profile_resource is not None:
            raw = load_entry_profile(entry)
            try:
                data = yaml.safe_load(raw)
                profile = ExecutionProfile.model_validate(data)
                validate_execution_profile(profile)
            except Exception as exc:
                where = entry.source_package or "backend/src/meho_backplane/connectors/profiles/"
                raise CatalogError(
                    f"shipped profile resource {entry.profile_resource!r} (catalog row {row}) "
                    f"failed dry-run parse / scheme validation: "
                    f"{type(exc).__name__}: {exc}. Fix the profile under {where} or drop "
                    "profile_resource from the row."
                ) from exc
