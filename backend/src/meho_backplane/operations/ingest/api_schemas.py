# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

# code-quality-allow: file-size — one cohesive request/response model module
# for the connectors-ingest surface; already over the line-count limit on
# origin/main. This change only adds the DroppedOpModel projection + two
# additive fields on IngestionResultModel (security review T3-F01).

"""Pydantic-v2 request / response models for the connectors-ingest surface.

Shared by the REST router (G0.7-T6, ``api/v1/connectors_ingest.py``)
and the admin MCP tools (G0.7-T7, ``mcp/tools/connector_admin.py``).
Both surfaces hit the same service layer in :mod:`pipeline` and
:mod:`service`; defining the request / response shapes once lets the
sibling tasks consume them verbatim rather than rebuilding parallel
Pydantic trees.

The shapes are deliberately conservative:

* ``frozen=True`` on every model — responses flow read-only and any
  in-place mutation surfaces as a Pydantic error rather than a
  silently-modified payload.
* ``extra="forbid"`` on every **request** body (G0.9-T2 / #729):
  :class:`IngestRequest`, :class:`SpecSource`, :class:`EditGroupBody`,
  :class:`EditOpBody`. Unknown fields fail 422 ``extra_forbidden`` at
  the framework boundary instead of being silently dropped, so a v0.2.1
  client mis-spelling ``impl_id`` as ``implementation_id`` (or the
  ``q`` / ``top_k`` names carried over from another search API) hears about it
  immediately rather than seeing a confusing required-field error or
  silent default. Response models keep the pydantic default
  (``extra="ignore"``) — they aren't validated against client input.
* ``IngestRequest.specs`` is a list of :class:`SpecSource` objects with
  one ``uri`` field so future per-spec knobs (auth headers, dialect
  pinning) can land without breaking the wire contract.
* :class:`ConnectorListItem` projects the minimum set the operator
  needs from :class:`OperationGroup` aggregation — connector_id +
  parsed coordinates + tenant scope + per-status group counts. It
  intentionally omits per-op detail because the review payload
  (:class:`ConnectorReviewPayload`) is the right place to surface
  that.

Status filter for ``GET /api/v1/connectors``: the operator picks
``staged`` / ``enabled`` / ``disabled`` / ``all``. The semantics:

* ``staged`` — at least one group is in ``review_status='staged'``;
  the connector is awaiting review.
* ``enabled`` — every group is ``review_status='enabled'``; the
  connector is fully live.
* ``disabled`` — every group is ``review_status='disabled'``; the
  connector is fully rolled back.
* ``all`` (or ``None`` query param) — no filter, return every visible
  connector.

A connector with a mixed group state (some enabled, some staged)
shows in the ``staged`` filter — the operator-facing question is "is
there anything left to review" and the answer is yes. This is the
same conservative shape T5's CLI ``meho connector list --status
staged`` will hit.
"""

from __future__ import annotations

import re
from datetime import datetime
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, PrivateAttr, field_validator, model_validator

from meho_backplane.connectors.profile import AuthSchemeName
from meho_backplane.input_refusal import FixedMessageError
from meho_backplane.operations.ingest.catalog import _compatibility_pattern_to_specifier
from meho_backplane.operations.ingest.job_phase import IngestJobPhase
from meho_backplane.operations.ingest.spec_address import (
    MAX_STORED_ADDRESS,
    MarkedSpecAddressError,
    ends_with_mark,
    stored_spec_address,
)

__all__ = [
    "AffectedSensorModel",
    "ConnectorListItem",
    "ConnectorListResponse",
    "ConnectorScope",
    "ConnectorState",
    "ConnectorStatusFilter",
    "DroppedOpModel",
    "EditGroupBody",
    "EditOpBody",
    "GroupSummaryModel",
    "GroupingResultModel",
    "IngestJobHandle",
    "IngestJobStatusResponse",
    "IngestRequest",
    "IngestResponse",
    "IngestionResultModel",
    "LoginSetupOutcome",
    "NextStep",
    "OperationOverrideList",
    "OperationOverrideRow",
    "SafetyChangeModel",
    "SpecSource",
]

#: Allowed values for the ``GET /api/v1/connectors?status=...`` filter.
#:
#: Mirrors the :class:`~meho_backplane.db.models.OperationGroup.review_status`
#: enum plus ``all`` for the no-filter case. ``None`` and ``all`` are
#: equivalent at the route layer; the explicit ``all`` value exists so
#: the CLI / MCP sibling tasks can use it as a sentinel without
#: needing to send ``status=<empty>``.
ConnectorStatusFilter = Literal["staged", "enabled", "disabled", "all"]

#: What happened to the login setup of an ingest with a login type (the
#: ``login_setup`` field of :class:`IngestionResultModel`). See
#: :mod:`meho_backplane.operations.ingest.login_setup`.
LoginSetupOutcome = Literal[
    "registered",
    "replaced",
    "unchanged",
    "served_by_connector_code",
    "served_by_builtin_login_setup",
]


class SpecSource(BaseModel):
    """One spec to ingest under a connector triple.

    ``uri`` is the operator's spec identifier and audit label. When the
    spec is *fetched* by the backend, only an ``https://`` URL is
    accepted -- the G0.16-T8 (#95) SSRF / local-file guard rejects
    ``http``, ``file://``, and bare paths so a spec URI cannot become a
    network-topology or filesystem oracle.

    ``content`` carries the spec text inline. The ``meho`` CLI reads
    ``docs:<connector-id>/<file>`` and ``file://`` sources **CLI-side**
    and uploads the bytes here, leaving ``uri`` as the audit label, so
    no local path or non-https scheme reaches the backend. When
    ``content`` is set the backend uses it verbatim (size-capped) and
    skips the fetch; when absent, ``uri`` is fetched under the https
    guard. A bare ``docs:`` URI that reaches the backend with no
    ``content`` is rejected with :exc:`UnsupportedSpecError` (#1535).

    Wrapped in its own model so future per-spec knobs (auth headers,
    dialect pinning, content-type override) can land without
    reshaping :class:`IngestRequest`. ``extra="forbid"`` rejects
    unknown fields (per the request-schema-strictness rule) so a
    typo in a nested ``specs[*]`` entry fails 422 at the body parse
    instead of being silently dropped.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    uri: str = Field(min_length=1, max_length=2048)
    # Inline spec text uploaded by the CLI for docs:/file:// sources.
    # ~20 MiB coarse char guard; the authoritative byte cap lives in
    # openapi._load_spec_bytes.
    content: str | None = Field(default=None, max_length=20 * 1024 * 1024)
    replaces: str | None = Field(
        default=None,
        min_length=1,
        max_length=MAX_STORED_ADDRESS,
        description=(
            "The address of an earlier source of this connector that this spec "
            "replaces. The import then updates that source's operations instead of "
            "refusing them as a clash. Only a person may set it: a call with an "
            "agent or service login is refused."
        ),
        # The CLI leaves the key out when unset, so it still works with a
        # server that does not know the field (``extra="forbid"``).
        json_schema_extra={"x-omitempty": True},
    )

    # The address as typed, kept only for the download (with_stored_address).
    _download_address: str | None = PrivateAttr(default=None)

    @property
    def download_address(self) -> str:
        """The address MEHO downloads the file from: the one the caller typed."""
        return self._download_address or self.uri

    def with_stored_address(self) -> SpecSource:
        """Return this spec with the stored form of ``uri`` and ``replaces``.

        The copy keeps the typed address for the download only
        (:attr:`download_address`). Everything else reads ``uri``, which
        then holds no user part, no query string and no fragment
        (:func:`~meho_backplane.operations.ingest.spec_address.stored_spec_address`).
        A typed ``uri`` that ends with a mark is refused
        (:class:`~meho_backplane.operations.ingest.spec_address.MarkedSpecAddressError`):
        a mark names an earlier source, so it belongs in ``replaces``, which
        takes a stored form as shown. A spec that has its stored form already
        comes back as it is, so each request works out each mark once.
        """
        if self._download_address is not None:
            return self
        if ends_with_mark(self.uri):
            raise MarkedSpecAddressError
        replaces = None if self.replaces is None else stored_spec_address(self.replaces)
        stored = self.model_copy(
            update={"uri": stored_spec_address(self.uri), "replaces": replaces}
        )
        stored._download_address = self.download_address
        return stored


#: Minimum digit count for a ``version`` to be treated as a Unix-epoch
#: timestamp rather than a product-line label. Unix-epoch **seconds**
#: have been 10 digits since 2001-09 (crossed 1e9) and stay 10 until
#: 2286; a 9-digit floor catches any epoch while never matching a real
#: version (which always carries dots / letters / dashes — ``9.0`` /
#: ``2.x`` / ``2026-04``). See :meth:`IngestRequest._reject_epoch_version`.
_EPOCH_VERSION_MIN_DIGITS = 9


def _version_looks_like_epoch(version: str) -> bool:
    """Return whether *version* is a bare Unix-epoch-magnitude integer.

    ``True`` only for an all-ASCII-digit string of at least
    :data:`_EPOCH_VERSION_MIN_DIGITS` characters — the shape a
    consumer-side probe-then-ingest loop stamps when it uses the probe
    run's epoch as the connector ``version`` (#2977). A legitimate
    connector version never matches (they carry ``.`` / letters / ``-``).
    """
    return version.isascii() and version.isdigit() and len(version) >= _EPOCH_VERSION_MIN_DIGITS


#: Matches an ``impl_id`` ending in ``-probe-<epoch>`` — a ``-probe-``
#: segment followed by a bare integer of at least
#: :data:`_EPOCH_VERSION_MIN_DIGITS` digits running to the end of the
#: string. The sibling of :func:`_version_looks_like_epoch` for the
#: #3061 shape, where the epoch rides the ``impl_id`` tail rather than
#: the ``version``. The ``-probe-`` anchor plus the trailing digit run
#: keep it off every legitimate connector: the stable probe impls end in
#: a bare ``-probe`` with no epoch (for example ``net-probe``), and no
#: real product-line impl_id (``harbor-rest`` / ``gh-rest`` / ``k8s``)
#: carries a
#: ``-probe-<digits>`` tail at all. ``[0-9]`` (not ``\d``) keeps it
#: ASCII-exact, identical to the migration's POSIX-regex reap predicate.
_PROBE_EPOCH_IMPL_ID_RE = re.compile(rf"-probe-[0-9]{{{_EPOCH_VERSION_MIN_DIGITS},}}$")


def _impl_id_looks_like_probe_epoch(impl_id: str) -> bool:
    """Return whether *impl_id* ends in the ``-probe-<epoch>`` accretion shape.

    The #3061 companion to :func:`_version_looks_like_epoch`: the
    consumer probe-then-ingest loop that keeps a *stable* ``version``
    (``9.0``) instead mints a per-run epoch into the ``impl_id``
    (``<impl>-probe-<epoch>``), so a changed ``impl_id`` renders a
    fresh ``(product, version, impl_id)`` triple on every run — the same
    unbounded-catalog defect #2977 fixed for the ``version`` column.
    """
    return _PROBE_EPOCH_IMPL_ID_RE.search(impl_id) is not None


class IngestRequest(BaseModel):
    """POST body for ``/api/v1/connectors/ingest``.

    Drives a full pipeline run: parse every spec in *specs*, call
    :func:`register_ingested_operations` once per spec under the same
    ``(product, version, impl_id)`` connector triple, then run
    :func:`run_llm_grouping` once for the whole connector. Multi-spec
    ingestion (a product whose API is split across several spec files) lands as
    multiple ``SpecSource`` entries in one request.

    Two mutually-exclusive request shapes:

    * **Explicit-quadruple shape** — ``product`` + ``version`` +
      ``impl_id`` + ``specs[]`` carry the resolved triple plus the
      spec sources the caller already knows. The MCP admin tool and
      the historical CLI manual mode use this shape.
    * **Catalog-driven shape** (G0.14-T9 / #1150) — ``catalog_entry``
      carries a ``"<product>/<version>"`` reference; the route
      handler resolves the entry against the packaged catalog (see
      :mod:`meho_backplane.operations.ingest.catalog`) and fills in
      ``product`` / ``version`` / ``impl_id`` / ``specs[]`` from the
      catalog entry before dispatching through the existing ingest
      path. REST-native agent runtimes that can't shell out to the
      CLI use this shape; the CLI's ``--catalog`` flag has been
      refactored to POST this shape rather than resolving the entry
      client-side.

    The two shapes are mutually exclusive: a body that sets
    ``catalog_entry`` alongside any of ``product`` / ``version`` /
    ``impl_id`` / ``specs[]`` fails 422 ``catalog_entry_conflict`` at
    the validator below. A body that sets neither fails 422
    ``ingest_request_underspecified``. ``base_url``, ``dry_run``, and
    ``tenant_id`` are accepted in both shapes.

    ``dry_run=True`` runs the register phase of the real import and
    rolls it back, and skips the grouping pass: the response carries
    the :class:`IngestionResultModel` counts (or the refusal) the real
    import would give, plus ``grouping=None``. It writes nothing.

    ``base_url`` is the optional default base URL for the auto-
    registered :class:`GenericRestConnector` shim; ``None`` leaves
    the shim unconfigured (the connector's eventual hand-coded
    subclass at G3.x will set its own base URL).

    ``tenant_id`` selects the write scope (#2085): ``None`` — whether
    the field is omitted or explicitly ``null`` — targets the
    built-in / global scope (``tenant_id IS NULL``), the same
    omit-equals-global semantics the MCP sibling
    ``meho_connector_ingest`` documents. The operator's own tenant
    UUID targets their tenant-curated namespace; any other UUID is
    rejected (unless the operator holds ``platform_admin``, #3800)
    with a synchronous 403 on both the sync and async
    branches by :meth:`IngestionPipelineService.authorize_scope`
    (checked eagerly at the route before the async job row is
    created, #2208, and again inside the service as defence-in-depth).
    Before #2085 the REST route resolved omission to the *caller's
    tenant*, diverging from the MCP surface — a consumer pasting the
    MCP-documented body into REST silently minted a tenant-scoped
    shadow copy of an existing global row (the dedup lookup is
    scope-aware and never matches across scopes).

    ``extra="forbid"`` rejects unknown body fields with 422
    ``extra_forbidden`` (G0.9-T2 / #729) — silent-drop on a typo
    would otherwise mean the pipeline runs with the wrong impl_id
    and the operator only finds out at review-time.
    """

    model_config = ConfigDict(frozen=True, extra="forbid", populate_by_name=True)

    product: str | None = Field(default=None, min_length=1, max_length=64)
    version: str | None = Field(default=None, min_length=1, max_length=64)
    impl_id: str | None = Field(default=None, min_length=1, max_length=128)
    specs: list[SpecSource] = Field(default_factory=list, max_length=16)
    catalog_entry: str | None = Field(default=None, min_length=1, max_length=128)
    base_url: str | None = Field(default=None, max_length=2048)
    #: Write scope for the ingested rows (#2085). The description below
    #: is load-bearing: it renders into the OpenAPI request schema (and
    #: the CLI's generated types), and the cross-surface parity test
    #: asserts it states the same omission semantics as the MCP tool
    #: description in ``mcp/tools/connector_ingest.py``.
    tenant_id: UUID | None = Field(
        default=None,
        description=(
            "Write scope for the ingested connector rows. Omit or pass "
            "null to ingest under the built-in / global scope "
            "(tenant_id IS NULL) — the same omit-equals-global "
            "semantics as the MCP tool meho_connector_ingest "
            "(platform_admin only: the rows are shared by every "
            "tenant). Pass your own tenant UUID for a "
            "tenant-scoped ingest; another tenant's UUID is rejected "
            "with 403 unless the caller holds platform_admin, which "
            "may ingest into another tenant when it names that "
            "tenant here (the write is audited)."
        ),
    )
    #: Explicit-quadruple counterpart to the catalog row's
    #: :attr:`ConnectorSpecEntry.spec_info_versions_compatible` opt-in
    #: (G0.16-T5 #1307). Lets an operator running the manual ``--spec``
    #: path declare that a self-versioning vendor spec — whose
    #: ``info.version`` is orthogonal to the connector's product-line
    #: ``version`` label — is compatible with that label, so the
    #: spec-vs-label cross-check in ``_validate_spec_versions`` widens
    #: against the declared band instead of raising
    #: :exc:`VersionMismatchError`. Each entry is a glob (``"2.x"`` /
    #: ``"9.0.x"``) or a PEP 440 specifier set (``">=2,<3"``); the
    #: field validator below rejects any other shape at request-
    #: validation time. ``None`` (the default) keeps the historical
    #: strict check. The route forwards a populated value to
    #: :meth:`IngestionPipelineService.ingest`; it is mutually
    #: exclusive with ``catalog_entry`` (the catalog row carries its
    #: own band) — see the ``catalog_entry_conflict`` validator below.
    #:
    #: T1 (#1646) — the vRLI catch-22:
    #: the version-stable ``/api/v2`` surface self-identifies as
    #: ``info.version="v2"`` while the seeded ``VcfLogsConnector``
    #: label is ``9.0``; no label ingested the canonical artifact
    #: until the manual path gained this catalog-parity opt-in.
    spec_info_versions_compatible: list[str] | None = Field(
        default=None,
        max_length=16,
    )
    #: Operator-selected named auth scheme for a **non-catalog** ingest
    #: (#2289). When set, the register phase synthesises a minimal
    #: :class:`~meho_backplane.connectors.profile.ExecutionProfile` (this
    #: scheme + secret-field names + scheme defaults) and stamps a
    #: dispatchable
    #: :class:`~meho_backplane.connectors.profiled.ProfiledRestConnector`
    #: instead of the non-dispatchable bare
    #: :class:`~meho_backplane.operations.ingest.connector_registration.GenericRestConnector`
    #: shim — staged behind the normal review/enable gate (#1971), never
    #: auto-enabled. Left ``None`` (the default) keeps the historical bare-shim
    #: behaviour byte-identical.
    #:
    #: A member of the closed
    #: :data:`~meho_backplane.connectors.profile.AuthSchemeName` catalog; the
    #: ``Literal`` rejects an unknown value **and every reserved typed-only
    #: shape** with a 422 closed-set error naming the allowed members. There is
    #: no free-form auth config (login URL / body template / token path) — that
    #: is the rejected-DSL door (#1177 / Goal #1964 Non-goals). Mutually
    #: exclusive with ``catalog_entry`` (catalog rows bind their profile via
    #: ``profile_resource`` + boot stamping, #2288).
    auth_scheme: AuthSchemeName | None = Field(
        default=None,
        description=(
            "Named auth scheme (closed catalog) for a non-catalog ingest. When "
            "set, the connector is stamped as a dispatchable profiled connector "
            "(staged behind review, never auto-enabled) instead of a "
            "non-dispatchable bare shim. Unknown / reserved schemes are rejected "
            "(422). No free-form auth config — selection only. Mutually exclusive "
            "with catalog_entry."
        ),
    )
    #: Optional override of the secret-bundle key **names** the selected
    #: ``auth_scheme``'s extractor reads at dispatch (e.g. ``["username",
    #: "password"]``). NAMES only — credential *values* are never carried in
    #: the request; they are resolved from the target's ``secret_ref`` at
    #: dispatch. Omitted → the per-scheme defaults
    #: (:data:`~meho_backplane.operations.ingest.ingest_profile.DEFAULT_SECRET_FIELDS`).
    #: Requires ``auth_scheme`` to be set (naming fields without selecting a
    #: scheme is a caller-side bug worth a 422).
    auth_secret_fields: list[str] | None = Field(
        default=None,
        max_length=8,
        description=(
            "Optional override of the secret-field NAMES the auth_scheme reads "
            "at dispatch (never the values — those stay in the target's "
            "secret_ref). Omit for the per-scheme defaults. Requires auth_scheme."
        ),
    )
    dry_run: bool = False
    #: Background-mode opt-out. ``True`` (default) fires the
    #: pipeline off the request thread and returns
    #: :class:`IngestJobHandle` at HTTP 202; ``False`` runs the
    #: pipeline inline and returns :class:`IngestResponse` at
    #: HTTP 200 -- the legacy v0.8.x shape kept for callers with
    #: small specs that still want a blocking response (CI tests,
    #: ``dry_run=True`` validation runs, ad-hoc shell scripts).
    #: ``dry_run=True`` ignores this flag and always runs inline --
    #: the dry run runs the register step and rolls it back, with no
    #: embedding and no grouping, so it never trips the liveness-probe
    #: deadline. Aliased to
    #: ``async`` on the wire (Python reserved word) so the JSON
    #: field reads naturally, same shape :class:`AgentRunRequest`
    #: established in G11.1-T4.
    async_: bool = Field(
        default=True,
        alias="async",
        description=(
            "Run the pipeline off the request thread (202 + job handle); "
            "set to false for the legacy blocking response. Ignored when "
            "dry_run=true."
        ),
    )

    @model_validator(mode="after")
    def _exactly_one_request_shape(self) -> IngestRequest:
        """Reject bodies that mix or omit both request shapes.

        Catalog-driven shape: ``catalog_entry`` set, every quadruple
        field unset / empty. Explicit-quadruple shape: every quadruple
        field set, ``catalog_entry`` unset. Anything else is a
        caller-side bug worth a 422 rather than a half-resolved
        downstream failure (the route handler can't tell which shape
        the caller intended, and silently picking one would land an
        ingest under either the wrong triple or a half-populated
        catalog entry).

        The error messages carry the convention's diagnostic shape
        (see :doc:`docs/codebase/error-message-shape.md`): a stable
        ``snake_case`` classifier prefix (``catalog_entry_conflict``
        / ``ingest_request_underspecified``) so REST callers and the
        MCP-driving agent can branch without re-parsing the prose.
        """
        catalog_set = self.catalog_entry is not None
        quadruple_set = (
            self.product is not None
            or self.version is not None
            or self.impl_id is not None
            or len(self.specs) > 0
        )
        if catalog_set and quadruple_set:
            raise FixedMessageError(
                "catalog_entry_conflict: 'catalog_entry' is mutually exclusive "
                "with 'product' / 'version' / 'impl_id' / 'specs[]'; "
                "supply only one request shape. "
                "See docs/codebase/error-message-shape.md.",
            )
        if catalog_set and self.spec_info_versions_compatible is not None:
            # The catalog row carries its own
            # ``spec_info_versions_compatible`` band (#1307); an
            # explicit one on a catalog-driven body would be silently
            # discarded during resolution, so reject it loudly rather
            # than let the operator believe their override took effect.
            raise FixedMessageError(
                "catalog_entry_conflict: 'spec_info_versions_compatible' is "
                "the explicit-quadruple counterpart of the catalog row's own "
                "compatibility band; drop it when using 'catalog_entry'. "
                "See docs/codebase/error-message-shape.md.",
            )
        if not catalog_set and not quadruple_set:
            raise FixedMessageError(
                "ingest_request_underspecified: supply either "
                "'catalog_entry' (catalog-driven shape) or "
                "'product' + 'version' + 'impl_id' + 'specs[]' "
                "(explicit-quadruple shape). "
                "See docs/codebase/error-message-shape.md.",
            )
        if catalog_set and self.auth_scheme is not None:
            # A catalog row binds its profile via ``profile_resource`` + boot
            # stamping (#2288); an operator-selected ``auth_scheme`` is the
            # non-catalog on-ramp (#2289). Mixing them would silently discard
            # the selection during catalog resolution, so reject it loudly.
            raise FixedMessageError(
                "catalog_entry_conflict: 'auth_scheme' is the non-catalog "
                "ingest on-ramp; a catalog row binds its own profile via "
                "profile_resource. Drop 'auth_scheme' when using "
                "'catalog_entry'. See docs/codebase/error-message-shape.md.",
            )
        if self.auth_secret_fields is not None and self.auth_scheme is None:
            # Naming the secret fields without selecting a scheme is a
            # caller-side bug: there is no extractor to read them.
            raise FixedMessageError(
                "ingest_request_underspecified: 'auth_secret_fields' names the "
                "secret keys the selected auth scheme reads, so it requires "
                "'auth_scheme' to be set. See docs/codebase/error-message-shape.md.",
            )
        if not catalog_set:
            # Explicit-quadruple shape — every quadruple field must
            # be set. Partial-quadruple bodies (e.g. impl_id missing)
            # would otherwise silently default to None and surface
            # downstream as a confusing register_ingested error.
            missing = [
                name
                for name, value in (
                    ("product", self.product),
                    ("version", self.version),
                    ("impl_id", self.impl_id),
                )
                if value is None
            ]
            if not self.specs:
                missing.append("specs")
            if missing:
                raise FixedMessageError(
                    "ingest_request_underspecified: explicit-quadruple shape "
                    f"requires {missing}. Supply the missing field(s), or use "
                    "the catalog-driven shape via 'catalog_entry'. "
                    "See docs/codebase/error-message-shape.md.",
                )
        return self

    @field_validator("auth_secret_fields")
    @classmethod
    def _auth_secret_fields_nonblank(cls, value: list[str] | None) -> list[str] | None:
        """Reject an empty list or a blank secret-field name.

        Mirrors :meth:`AuthSpec._secret_fields_nonempty`: naming zero fields
        (or a blank one) is a malformed selection, not a credential-less auth
        shape. ``None`` (use the per-scheme defaults) is the common path and
        passes untouched. The values are field *names* only — the credential
        values are resolved from the target's ``secret_ref`` at dispatch and
        never ride this request.
        """
        if value is None:
            return value
        if not value:
            raise ValueError(
                "auth_secret_fields must be null (scheme defaults) or a non-empty list"
            )
        if any(not field.strip() for field in value):
            raise ValueError("auth_secret_fields entries must be non-blank")
        return value

    @field_validator("spec_info_versions_compatible")
    @classmethod
    def _compatibility_patterns_are_parseable(cls, value: list[str] | None) -> list[str] | None:
        """Reject malformed compat patterns at request-validation time.

        Mirrors the catalog field's
        :meth:`ConnectorSpecEntry._compatibility_patterns_are_parseable`
        so the manual ``--spec`` opt-in fails the same way the catalog
        opt-in does: a glob (``"2.x"`` / ``"9.0.x"``) or a PEP 440
        specifier set (``">=2,<3"``) passes; anything else (a bare
        product-line token like ``"v2"``, a typo, a blank) raises a
        ``ValueError`` the route surfaces as 422 ``extra``-class
        validation. Compiling here — rather than only inside
        ``_validate_spec_versions`` mid-pipeline — gives the operator
        the diagnostic before any spec is fetched or parsed.
        """
        if value is None:
            return value
        if not value:
            raise ValueError(
                "spec_info_versions_compatible must be null (no opt-in) or a non-empty list"
            )
        normalized: list[str] = []
        for raw_pattern in value:
            pattern = raw_pattern.strip()
            _compatibility_pattern_to_specifier(pattern)
            normalized.append(pattern)
        return normalized

    @field_validator("version")
    @classmethod
    def _reject_epoch_version(cls, value: str | None) -> str | None:
        """Reject a ``version`` that is a bare Unix-epoch integer (#2977).

        A connector version is a stable product-line label (``9.0`` /
        ``2.x`` / ``2026-04``), never a per-run timestamp. The
        consumer-side probe-then-ingest loop that filed #2977 stamped the
        probe run's epoch as ``version`` (rendering ``<impl>-probe-<epoch>``),
        so every run produced a fresh ``(product, version, impl_id)``
        triple — a new catalog row per probe, accumulating without bound
        because nothing reaps them (the dedup upsert is keyed on that
        triple, so a changed ``version`` never matches an existing row).
        Rejecting the epoch shape here — on the one :class:`IngestRequest`
        both the REST route and the ``meho_connector_ingest`` MCP tool
        construct through — stops the growth at the source on every
        surface; the ``0075`` data migration reaps the rows already
        leaked in.

        ``None`` (the catalog-driven shape, where ``version`` is resolved
        server-side from the packaged — and therefore never epoch —
        catalog entry) passes untouched. The ``snake_case`` classifier
        follows the T11 error-message-shape convention so callers branch
        without re-parsing the prose.
        """
        if value is not None and _version_looks_like_epoch(value):
            raise FixedMessageError(
                "connector_version_epoch_rejected: the version "
                "is a Unix-epoch-like integer, not a stable "
                "connector version (e.g. '9.0', '2.x', '2026-04'). An "
                "epoch version renders a fresh connector_id on every "
                "ingest, minting the unbounded '<impl>-probe-<epoch>' "
                "catalog rows #2977 fixes. Re-ingest under a stable "
                "product-line version. See docs/codebase/error-message-shape.md."
            )
        return value

    @field_validator("impl_id")
    @classmethod
    def _reject_probe_epoch_impl_id(cls, value: str | None) -> str | None:
        """Reject an ``impl_id`` ending in ``-probe-<epoch>`` (#3061).

        The sibling shape to the epoch-``version`` guard above:
        :meth:`_reject_epoch_version` catches the consumer probe-then-ingest
        loop that stamps the epoch as ``version``, but the loop that filed
        #3061 keeps a *legitimate* ``version`` (``9.0``) and mints the
        per-run epoch into the ``impl_id`` instead
        (``<impl>-probe-<epoch>``, rendering
        ``connector_id="<impl>-probe-<epoch>-9.0"``). ``9.0`` is a real
        product-line version, so the ``version`` guard never fires — yet a
        changed ``impl_id`` still renders a fresh ``(product, version,
        impl_id)`` triple, so the upsert INSERTs a new connector per run
        and the catalog grows without bound exactly as #2977 described.
        Rejecting the shape here — on the one :class:`IngestRequest` both
        the REST route and the ``meho_connector_ingest`` MCP tool construct
        through — stops the growth at the source on every surface; the
        ``0088`` data migration reaps the rows already leaked in. The
        upstream fingerprint/probe glue that mints the epoch is
        consumer-side (a different repo), so this boundary guard is the
        backplane's durable defence.

        ``None`` (the catalog-driven shape, where ``impl_id`` is resolved
        server-side from the packaged — and therefore never epoch —
        catalog entry) passes untouched. The ``snake_case`` classifier
        follows the T11 error-message-shape convention so callers branch
        without re-parsing the prose.
        """
        if value is not None and _impl_id_looks_like_probe_epoch(value):
            raise FixedMessageError(
                "connector_impl_id_probe_epoch_rejected: the impl_id "
                "ends in a '-probe-<epoch>' Unix-epoch tail, not a "
                "stable impl_id (e.g. 'harbor-rest', 'net-probe'). A "
                "per-run epoch renders a fresh connector_id on every ingest, "
                "minting the unbounded '<impl>-probe-<epoch>' catalog rows "
                "#3061 fixes. Re-ingest under a stable impl_id. "
                "See docs/codebase/error-message-shape.md."
            )
        return value


class AffectedSensorModel(BaseModel):
    """Pydantic projection of
    :class:`~meho_backplane.operations.ingest.register_ingested.AffectedSensor`.

    Identity of one Sensor row pinning a reclassified op (#2702) —
    enough for the operator to find and re-audit it.
    """

    model_config = ConfigDict(frozen=True)

    id: UUID
    name: str
    tenant_id: UUID


class SafetyChangeModel(BaseModel):
    """Pydantic projection of
    :class:`~meho_backplane.operations.ingest.register_ingested.SafetyChange`.

    One op whose persisted ``safety_level`` a re-ingest overwrote with
    a different value (#2702), plus every Sensor pinning it — those
    sensors keep auto-executing the op on schedule under the stale
    create-time ``safe`` assumption until the operator re-audits them.
    """

    model_config = ConfigDict(frozen=True)

    op_id: str
    old_safety_level: str
    new_safety_level: str
    affected_sensors: list[AffectedSensorModel] = Field(default_factory=list)


class DroppedOpModel(BaseModel):
    """Pydantic projection of
    :class:`~meho_backplane.operations.ingest.op_allowlist.DroppedOp`.

    One operation the product's declared ingest op allowlist excluded
    before persistence (security review T3-F01) — surfaced so the operator
    sees exactly what an ingest of a wider spec dropped.
    """

    model_config = ConfigDict(frozen=True)

    method: str
    path: str


class RefusedOpModel(BaseModel):
    """Pydantic projection of
    :class:`~meho_backplane.operations.ingest.register_ingested.RefusedOp`.

    One imported operation that was not written, because a typed operation
    of the connector already has its id.
    """

    model_config = ConfigDict(frozen=True)

    op_id: str
    reason: str


class IngestionResultModel(BaseModel):
    """Pydantic projection of
    :class:`~meho_backplane.operations.ingest.register_ingested.IngestionResult`.

    The dataclass lives in :mod:`register_ingested` so the helper
    can stay framework-agnostic; this model is the wire-format twin
    the routes return. Fields mirror the dataclass one-for-one with
    an extra ``connector_id`` echo for round-trip clarity.
    ``safety_changes`` (#2702) is additive with an empty-list default,
    so pre-existing clients see no shape change on ingests that
    reclassify nothing. ``dropped_count`` / ``dropped_ops`` (T3-F01) are
    likewise additive with empty defaults — ``0`` / ``[]`` for every
    product that declares no ingest op allowlist.
    """

    model_config = ConfigDict(frozen=True)

    connector_id: str
    inserted_count: int
    updated_count: int
    skipped_count: int
    connector_registered: bool
    operations_grouped: bool
    safety_changes: list[SafetyChangeModel] = Field(default_factory=list)
    dropped_count: int = 0
    dropped_ops: list[DroppedOpModel] = Field(default_factory=list)
    login_setup: LoginSetupOutcome | None = Field(
        default=None,
        description=(
            "What happened to the login setup of an ingest with a login type. "
            "registered: the scope's calls use it now. replaced: it replaced a "
            "different login setup of the same scope (audited with the old and the "
            "new login type). unchanged: the same login setup was already in place. "
            "served_by_connector_code / served_by_builtin_login_setup: hand-written "
            "connector code or a shipped or built-in login setup serves this "
            "connector for every tenant, so this login setup is saved but not used. "
            "A tenant's login setup applies only to that tenant's calls. Null for an "
            "ingest without a login type."
        ),
    )
    refused_ops: list[RefusedOpModel] = Field(
        default_factory=list,
        description=(
            "Operations of the spec that were not written, because a typed "
            "operation of this connector already has the same id. The typed "
            "operation is left as it is. Empty in the common case."
        ),
    )


class GroupSummaryModel(BaseModel):
    """Pydantic projection of
    :class:`~meho_backplane.operations.ingest.llm_groups.GroupSummary`.

    One row per group: how many ops this run added to it, and how many
    typed, composite, and ingested ops it holds now.
    ``typed_operation_count > 0`` means a typed registrar owns the
    group; grouping never files ingested ops into such a group.
    Composite ops do not make a group typed.
    """

    model_config = ConfigDict(frozen=True)

    group_key: str
    created: bool
    operations_added: int
    typed_operation_count: int
    composite_operation_count: int
    ingested_operation_count: int


class GroupingResultModel(BaseModel):
    """Pydantic projection of
    :class:`~meho_backplane.operations.ingest.llm_groups.GroupingResult`.

    Mirrors the dataclass; rendered alongside :class:`IngestionResultModel`
    in the ingest response so the operator sees both counts.
    ``unassigned_op_ids`` names the operations still without a group
    (sorted, capped); ``operations_unassigned`` is the full count.
    """

    model_config = ConfigDict(frozen=True)

    connector_id: str
    groups_created: int
    operations_assigned: int
    operations_unassigned: int
    unassigned_op_ids: list[str] = Field(default_factory=list)
    llm_call_count: int
    llm_duration_ms: float
    groups: list[GroupSummaryModel] = Field(default_factory=list)


class IngestResponse(BaseModel):
    """Response shape for ``POST /api/v1/connectors/ingest``.

    ``ingestion`` is always present. ``grouping`` is ``None`` for the
    dry-run path (no DB writes, no LLM call) and for the no-op
    re-run path (every op already grouped from a prior pass).

    The response carries no audit_log id explicitly — the chassis
    audit middleware writes one row per HTTP request with the route
    path bound, and the service-level helpers
    (:func:`register_ingested_operations`, :func:`run_llm_grouping`)
    write their own per-call rows under
    ``meho_connector_llm_grouping`` etc.
    """

    model_config = ConfigDict(frozen=True)

    ingestion: IngestionResultModel
    grouping: GroupingResultModel | None = None


#: Lifecycle state of a row in the ``GET /api/v1/connectors`` response.
#:
#: G0.9.1-T1 (#773). Splits the two operator-meaningful states the listing
#: surfaces:
#:
#: * ``"ingested"`` — the connector has at least one row in
#:   ``operation_group`` / ``endpoint_descriptor`` and the dispatcher can
#:   resolve it via :func:`~meho_backplane.operations._lookup.connector_exists`.
#:   ``call_operation`` / ``list_operation_groups`` / ``search_operations``
#:   will return data (or a documented empty) for this ``connector_id``.
#: * ``"registered"`` — the connector class is registered in the v2 registry
#:   (via :func:`~meho_backplane.connectors.registry.register_connector_v2`)
#:   but no descriptor / group rows exist yet. The dispatcher cannot
#:   resolve it; ``list_operation_groups`` / ``search_operations`` /
#:   ``call_operation`` return ``UnknownConnectorError`` (REST → 404).
#:   The state is *visible-but-not-dispatchable*: operators see the
#:   connector exists, but know not to call it until the ingest /
#:   typed-op registration lands rows under it.
#: * ``"package_not_installed"`` — every operation row of the connector
#:   was written by a connector package that is not installed in this
#:   MEHO (#5560). The rows are hidden, so nothing can be called. The row
#:   is listed with zero counts, ``dispatchable=False`` and a ``next_step``
#:   that names the package. Installing the package again brings the
#:   connector back.
#: * ``"code_not_installed"`` — the code of the connector is not in this
#:   MEHO (#5585): its typed rows have no package name, none of their
#:   handlers imports and no connector class resolves. Nothing can be
#:   called. The row is listed with zero counts, ``dispatchable=False`` and
#:   a ``next_step`` that says the code is missing. A MEHO with the code
#:   brings the connector back.
#:
#: Rows whose ``connector_id`` round-trips through
#: :func:`parse_connector_id` to a triple the dispatcher cannot resolve
#: (stale-rename DB rows, class-side-only entries whose v2-registry
#: product disagrees with the parser's derived product) are dropped
#: before the listing returns — they have no operator-meaningful state.
ConnectorState = Literal["ingested", "registered", "package_not_installed", "code_not_installed"]


#: Operator-facing scope discriminator for a connector row.
#:
#: #2474. A named projection of ``tenant_id``: ``"builtin"`` for the
#: global rows every operator sees (``tenant_id IS NULL``), ``"tenant"``
#: for tenant-curated rows (``tenant_id == <operator tenant>``). The
#: field is additive and fully derivable from ``tenant_id`` — it exists
#: because ``connector_id`` encodes only ``(impl_id, version)``, so a
#: connector ingested once built-in and once tenant-scoped (the #2085
#: re-ingest trap; default fixed by #2204 in v0.20.0, but legacy rows
#: persist on live deploys) renders the *same* ``connector_id`` twice.
#: Without a scope discriminator a consumer counting unique connectors
#: or picking the row ``call_operation`` resolves cannot tell the two
#: apart. See :attr:`ConnectorListItem.shadowed_by_tenant_scope` for the
#: precedence marker that names which of a twin pair actually dispatches.
ConnectorScope = Literal["builtin", "tenant"]


#: Operator-facing authoring-mode discriminator for a connector row.
#:
#: G0.28-T6 (#1979). Orthogonal to :data:`ConnectorState` (the
#: dispatch-resolution lifecycle): ``state`` answers "do descriptor rows
#: exist for this connector_id", ``kind`` answers "what kind of connector
#: backs it and can it actually authenticate + execute". The two are
#: surfaced side by side rather than collapsed because they move
#: independently -- a ``state="ingested"`` row can be any of the four
#: kinds depending on which connector class the resolver lands on.
#:
#: Projected from the v2 resolver's
#: :data:`~meho_backplane.connectors.base.ShimKind` tier for the row's
#: ``(product, version)`` line (the same resolver replay the enable-time
#: advisories run, G0.28-T5 #1971) crossed with the review-gate state:
#:
#: * ``"typed"`` -- the resolver lands on a hand-coded
#:   :class:`~meho_backplane.connectors.base.Connector` subclass
#:   (``shim_kind == "none"``). Fully dispatchable.
#: * ``"ingested-shim"`` -- the resolver lands on a bare
#:   :class:`~meho_backplane.operations.ingest.connector_registration.GenericRestConnector`
#:   auto-shim (``shim_kind == "bare"``), or no connector class resolves
#:   at all. Non-dispatchable: its ``auth_headers`` / ``execute`` raise
#:   :class:`NotImplementedError` (``connector_unsupported`` /
#:   ``cause='unreplaced_auto_shim'``). The dead end #1627 surfaces.
#: * ``"profiled"`` -- the resolver lands on a
#:   :class:`~meho_backplane.connectors.profiled.ProfiledRestConnector`
#:   (``shim_kind == "profiled"``) backed by a reviewed
#:   :class:`~meho_backplane.connectors.schemas.ExecutionProfile`, and the
#:   review gate has been cleared (at least one op is enabled).
#:   Dispatchable.
#: * ``"profiled-but-unreviewed"`` -- the resolver lands on a
#:   :class:`~meho_backplane.connectors.profiled.ProfiledRestConnector`
#:   but no op has been enabled yet. Stamping the profile made the
#:   connector dispatchable in principle, but the review gate (#1971) is
#:   still closed -- nothing dispatches until the operator enables an op.
#:   The sub-state #1971 previously surfaced only as an enable-time
#:   warning is now visible on the list / review surfaces.
ConnectorAuthoringKind = Literal[
    "typed",
    "ingested-shim",
    "profiled",
    "profiled-but-unreviewed",
]


class NextStep(BaseModel):
    """Self-describing in-product hint pointing at the verb that closes the workflow.

    Surfaced on :class:`ConnectorListItem` rows whose :attr:`~ConnectorListItem.state`
    is ``"registered"`` (G0.13-T3 / #1133). An ``"ingested"`` row sets
    :attr:`ConnectorListItem.next_step` to ``None`` because the dispatcher
    already resolves operations against it -- there is nothing left for the
    operator to do.

    Two ``verb`` shapes ship:

    * ``meho connector ingest --catalog <product>/<version>`` -- when the
      connector-spec catalog (G0.7-T8 / #743) carries an entry for the
      registry's ``(product, version)``. The operator copies the verb,
      ``meho connector ingest`` looks up the upstream spec URL, and
      dispatchability follows after operator review.
    * ``meho connector ingest --product <p> --version <v> --impl <i> --spec <uri>``
      -- when the catalog has no entry. The ``rationale`` makes the
      missing-catalog branch explicit so the operator knows they need
      to source the OpenAPI spec themselves.

    Frozen for the same reason every wire shape in this module is frozen:
    responses are read-only and any in-place mutation should surface as a
    Pydantic error rather than a silently-modified payload.
    """

    model_config = ConfigDict(frozen=True)

    verb: str = Field(min_length=1, max_length=512)
    rationale: str = Field(min_length=1, max_length=512)


class ConnectorListItem(BaseModel):
    """One row in the ``GET /api/v1/connectors`` response.

    Projects :class:`OperationGroup` aggregation. ``connector_id`` is
    the operator-facing identifier (``"<impl_id>-<version>"``);
    ``product`` / ``version`` / ``impl_id`` are the parsed triple.

    ``tenant_id`` is ``None`` for built-in / global connectors and a
    UUID for tenant-curated ones. ``group_count`` totals the rows
    visible to the caller; the three ``*_group_count`` fields split
    that total by ``review_status`` so operators can spot
    review-queue backlog at a glance.

    ``operation_count`` is the sum of operations across all groups
    in scope; ``enabled_operation_count`` (G0.23-T5 / #1636) is the
    subset of those rows whose per-op ``is_enabled`` flag is set --
    the operations the dispatcher will actually resolve
    (dispatchable), vs ingested-but-disabled rows that only surface
    in review. The naming mirrors the ``*_group_count`` family above:
    the unprefixed field is the total, the ``enabled_``-prefixed
    field is the subset. Kept additive (rather than renaming the
    total to ``total_operation_count``) so existing consumers of
    ``operation_count`` -- the CLI's ``listEntry`` decode shape and
    every ``meho_connector_list`` client -- keep working unchanged.
    Mind the axis difference between the two ``enabled_*`` fields:
    ``enabled_group_count`` buckets groups by *review_status*, while
    ``enabled_operation_count`` counts the per-op ``is_enabled`` bit
    (the dispatchability flag that survives connector-level
    enable/disable cycles via operator overrides). Useful for the
    CLI's ``meho connector list --status staged`` summary view and
    for an LLM browsing the catalog: a big ingested connector
    can carry thousands of ops of which only a fraction are enabled, and before the
    split nothing on the row said which of the two numbers
    ``operation_count`` was.

    ``state`` (G0.9.1-T1 / #773) distinguishes *dispatchable* rows
    (``"ingested"`` — DB-backed, resolves through the dispatcher) from
    *registered-but-empty* rows (``"registered"`` — v2-registry entries
    without descriptor rows yet). Rows that wouldn't round-trip
    through the resolver at all (stale-impl_id DB rows, v2 entries
    whose registry product disagrees with the parser's derived
    product) are filtered out before the response is built;
    ``connector_id``s the listing emits are guaranteed to resolve
    through :func:`~meho_backplane.operations._lookup.connector_exists`
    when ``state == "ingested"``, and explicitly labelled
    not-yet-dispatchable when ``state == "registered"``. Defaults to
    ``"ingested"`` so existing call sites (tests, MCP fakes)
    construct rows without breakage. ``"package_not_installed"`` (#5560)
    marks a connector whose rows all come from a connector package that
    is not installed: it is listed so the operator sees why it cannot be
    used, with zero counts and ``dispatchable=False``.
    ``"code_not_installed"`` (#5585) marks a connector whose code is not in
    this MEHO, listed the same way.

    ``next_step`` (G0.13-T3 / #1133) is the self-describing hint that
    closes the workflow gap the v0.6.0 RDC dogfood surfaced (signal 11:
    half-registered connectors fail lookup with no in-product hint
    about what verb closes the workflow). It is a :class:`NextStep`
    object on ``state="registered"`` rows and ``None`` on
    ``state="ingested"`` rows (no operator action remains for an
    ingested connector) — with one exception: a tenant row stored under
    a former product name (rows saved before a product rename,
    #4889) can never be called, so it ships ``dispatchable=False`` plus
    a ``next_step`` naming ``meho connector delete <id>`` as the
    clean-up. For registered rows the hint is computed against the curated
    connector-spec catalog (#743): when the catalog carries an entry
    for the registry's ``(product, version)`` the verb points at
    ``meho connector ingest --catalog ...``; otherwise it points at
    the manual-mode flags. Defaults to ``None`` so existing
    construction call sites (tests, MCP fakes) continue to compile
    without explicit assignment.

    ``kind`` (G0.28-T6 / #1979) is the authoring-mode discriminator —
    typed / ingested-shim / profiled / profiled-but-unreviewed — an
    **additive** sibling to ``state`` (which is deliberately left
    unchanged: it is the documented dispatch-resolution state machine
    with its own consumers). ``dispatchable`` is the boolean roll-up of
    the same projection: ``True`` for ``typed`` and ``profiled``,
    ``False`` for ``ingested-shim`` and ``profiled-but-unreviewed``.
    Together they let the operator console / CLI distinguish a working
    profiled connector from a dead bare shim, which neither ``state``
    nor the count fields could express. Both default to the bare-shim
    reading (``kind="ingested-shim"``, ``dispatchable=False``) so
    existing construction call sites (tests, MCP fakes) keep working;
    the listing always sets them explicitly. See
    :data:`ConnectorAuthoringKind`.

    ``scope`` (#2474) is the named projection of ``tenant_id`` —
    ``"builtin"`` for ``tenant_id IS NULL`` rows, ``"tenant"`` for
    tenant-curated ones. It is additive and fully derivable from
    ``tenant_id``, but surfacing it directly lets a consumer key on it
    without re-deriving. ``shadowed_by_tenant_scope`` is the precedence
    marker: within a single response, a ``"builtin"`` row carries
    ``True`` when a ``"tenant"`` row shares its ``connector_id`` **and**
    ``product`` (the rule dispatch uses; a tenant row under a former
    product name, #4889, shares the id but shadows nothing) — i.e.
    the built-in copy is *shadowed* by a tenant-scoped twin that
    :func:`~meho_backplane.operations._lookup.lookup_descriptor` resolves
    first (tenant-wins dispatch precedence). The two fields exist because
    ``connector_id`` encodes only ``(impl_id, version)``, so scope twins
    from the #2085 re-ingest trap render the same id twice; the marker
    tells an agent exactly which row ``call_operation`` dispatches to and
    lets it count unique connectors. Both default to the built-in,
    unshadowed reading (``scope="builtin"``, ``shadowed_by_tenant_scope
    =False``) so existing construction call sites (tests, MCP fakes)
    keep working; the listing sets ``scope`` explicitly per row and
    stamps ``shadowed_by_tenant_scope`` in a post-pass over the full
    response. Invariant: within one response no two rows share
    ``(connector_id, scope)``, with one exception: a tenant row stored
    under a former product name (#4889) sits next to the tenant's
    current copy of the same id; ``product`` tells the two apart. See
    :data:`ConnectorScope`.
    """

    model_config = ConfigDict(frozen=True)

    connector_id: str
    product: str
    version: str
    impl_id: str
    tenant_id: UUID | None
    group_count: int
    staged_group_count: int
    enabled_group_count: int
    disabled_group_count: int
    operation_count: int
    enabled_operation_count: int
    state: ConnectorState = "ingested"
    next_step: NextStep | None = None
    kind: ConnectorAuthoringKind = "ingested-shim"
    dispatchable: bool = False
    scope: ConnectorScope = "builtin"
    shadowed_by_tenant_scope: bool = False


class ConnectorListResponse(BaseModel):
    """Unified list envelope for ``GET /api/v1/connectors``.

    The `{items, next_cursor}` shape codified in
    ``docs/codebase/api-shape-conventions.md`` §2. This listing is not
    cursor-paginated, so ``next_cursor`` is always ``None``; the field
    is present so a client reads it without a ``KeyError`` guard and so
    the endpoint can grow keyset pagination later without a further
    breaking change.
    """

    model_config = ConfigDict(frozen=True)

    items: list[ConnectorListItem]
    next_cursor: str | None = None


_CATEGORY_PATTERN = "^[a-z][a-z0-9_-]{0,62}$"
_CATEGORY_DESCRIPTION = (
    "A category of the taxonomy. A change of rights: send it without other "
    "fields; the answer is 202 and the change waits until a tenant admin "
    "approves it in the web console."
)
_LABELS_DESCRIPTION = (
    "Free key=value labels. Same rules as category: a request of its own that "
    "waits for a tenant admin's approval in the web console."
)


class EditGroupBody(BaseModel):
    """PATCH body for ``/api/v1/connectors/{id}/groups/{key}``.

    Both fields optional but at least one must be set; the route
    layer translates "neither set" into a 400. ``when_to_use`` is
    the load-bearing operator-authored prose the LLM proposed at
    grouping time; ``name`` is the Title Case display name.

    Pydantic-side ``max_length`` caps line up with the underlying
    :class:`OperationGroup.when_to_use` /
    :class:`OperationGroup.name` columns. Empty strings are
    rejected — operators that want to "clear" the field should
    re-run grouping rather than blank it.

    ``extra="forbid"`` (G0.9-T2 / #729) means an unknown field —
    e.g. a client mis-spelling ``when_to_use`` as ``whentouse`` —
    fails 422 instead of being silently dropped (which would
    surface as a confusing 400 "at least one field must be set"
    from the route layer).
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    when_to_use: str | None = Field(default=None, min_length=1, max_length=2048)
    name: str | None = Field(default=None, min_length=1, max_length=128)
    category: str | None = Field(
        default=None,
        pattern=_CATEGORY_PATTERN,
        description=_CATEGORY_DESCRIPTION,
    )
    labels: dict[str, str] | None = Field(
        default=None, max_length=32, description=_LABELS_DESCRIPTION
    )


class EditOpBody(BaseModel):
    """PATCH body for ``/api/v1/connectors/{id}/operations/{op_id}``.

    Per-op operator overrides. At least one field must be set.

    ``safety_level`` is the bounded enum from
    :class:`~meho_backplane.db.models.EndpointDescriptor.safety_level`
    (``safe`` / ``caution`` / ``dangerous`` / ``destructive``); a value
    outside the set is rejected by Pydantic before the service layer sees
    it. It can only raise the level above the classification (#4711).

    ``safety_level`` and ``requires_approval`` are stored as an operator
    override, apart from the value in code or in the API description, so
    they survive a restart and a re-ingest (#4711). ``requires_approval:
    false`` where the classification requires approval needs
    ``platform_admin``, a ``reason`` and a fresh sign-in; it is never
    allowed for a destructive operation.

    ``reason`` is written to the audit row. It is required to turn
    approval off.

    ``is_enabled`` is the per-op override that wins over the group
    cascade (see :meth:`ReviewService.edit_op` for the full
    semantics). ``requires_approval`` flips the per-op flag that
    forces the dispatcher to write an audit row in
    ``status='pending'`` and wait for an operator decision before
    executing.

    ``custom_description`` is the operator's free-form override
    that the agent surfaces in place of the upstream spec's
    ``description`` field; capped at 4096 chars to keep audit-log
    payloads bounded.

    ``extra="forbid"`` (G0.9-T2 / #729) rejects unknown fields with
    422 ``extra_forbidden`` — same fail-loud posture as every other
    public v1 request schema.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    custom_description: str | None = Field(default=None, min_length=1, max_length=4096)
    safety_level: Literal["safe", "caution", "dangerous", "destructive"] | None = None
    requires_approval: bool | None = None
    is_enabled: bool | None = None
    reason: str | None = Field(default=None, min_length=1, max_length=1024)
    category: str | None = Field(
        default=None,
        pattern=_CATEGORY_PATTERN,
        description=_CATEGORY_DESCRIPTION,
    )
    labels: dict[str, str] | None = Field(
        default=None, max_length=32, description=_LABELS_DESCRIPTION
    )


class OperationOverrideRow(BaseModel):
    """One operator override of a risk level or approval flag (#4711).

    ``scope`` is ``tenant`` (the change applies to ``tenant_id`` only) or
    ``install`` (the whole install). ``safety_level`` / ``requires_approval``
    are the values that apply in that scope: the value in code with every
    override there, the classification entries and the floors, as at
    dispatch. ``reason`` is the reason a platform admin gave for
    turning approval off.
    """

    model_config = ConfigDict(frozen=True)

    connector_id: str
    op_id: str
    scope: Literal["tenant", "install"]
    tenant_id: UUID | None
    safety_level: str | None
    requires_approval: bool | None
    reason: str | None
    set_by_sub: str
    set_at: datetime
    # #6038: the classification fields. No call reads the classification,
    # so they keep their empty values: no category, no labels, no
    # ``rule_ref``, and ``always_wait`` false.
    category: str | None = None
    labels: dict[str, str] = Field(default_factory=dict)
    always_wait: bool = False
    rule_ref: str | None = None


class OperationOverrideList(BaseModel):
    """Response body for ``GET /api/v1/connectors/operation-overrides`` (#4711)."""

    model_config = ConfigDict(frozen=True)

    overrides: list[OperationOverrideRow]


class EditOpWarning(BaseModel):
    """One advisory attached to an ``edit_op`` write (G0.23-T4 #1630).

    Emitted when the edit is legal and **was applied**, but the
    operator should know something about what they just enabled. Two
    producers, both keyed off the enable-time resolver probe that
    classifies the connector ``is_enabled=True`` would dispatch through
    (G0.28-T5 #1971 split the original single ``unreplaced_auto_shim``
    code into a tri-state vocabulary mirroring
    :data:`~meho_backplane.connectors.base.ShimKind`):

    * ``unreplaced_auto_shim`` — the resolved connector is the
      unconfigured bare ingest auto-shim
      (:class:`~meho_backplane.operations.ingest.connector_registration.GenericRestConnector`,
      ``shim_kind == "bare"``). Dispatch is then guaranteed to fail with
      the ``connector_unsupported`` / ``cause='unreplaced_auto_shim'``
      structured error (G0.23-T1 #1627). The remediation is to write the
      per-product Connector subclass; re-ingesting will not replace it.
    * ``profiled_but_unreviewed`` — the resolved connector is a
      :class:`~meho_backplane.connectors.profiled.ProfiledRestConnector`
      (``shim_kind == "profiled"``). A profiled connector IS
      dispatchable, so this is not a dead end — but stamping its
      :class:`ExecutionProfile` deliberately did not auto-enable
      dispatch (the review gate is the load-bearing interlock, #1971),
      and this ``is_enabled=True`` write is the operator clearing that
      gate. The advisory confirms that the enable — not the stamp — is
      what made the op callable, so the operator owns the decision.

    ``code`` reuses the dispatch-time cause vocabulary verbatim
    (``unreplaced_auto_shim``) for the bare case so an operator — or an
    SDK — can correlate the proactive warning with the reactive
    dispatch error without a translation table. The ``Literal`` union is
    extended additively (client-compatible) as new tiers gain advisories.

    ``connector_class`` carries the resolved connector class's name
    (``AutoShim_<product>_<version>_<impl_id>`` for a bare shim; the
    profiled subclass's ``__name__`` for the profiled case) — the same
    key the dispatch error's ``extras`` payload uses. ``message`` is the
    operator-facing prose: what was applied and the relevant remediation
    or confirmation.
    """

    model_config = ConfigDict(frozen=True)

    code: Literal["unreplaced_auto_shim", "profiled_but_unreviewed"]
    connector_class: str
    message: str


class EditOpResponse(BaseModel):
    """Response body for ``PATCH /api/v1/connectors/{id}/operations/{op_id}``.

    G0.23-T4 (#1630) promoted the route from ``204 No Content`` to
    ``200`` with this envelope so enable-time advisories have a
    structured home on the wire. ``warnings`` is empty on the
    overwhelmingly common clean path; a non-empty list never blocks
    the write it annotates (the PATCH semantics are unchanged — the
    edit landed, audit row included, warnings or not).

    Shaped as a list (not a single nullable field) so multiple
    advisories can ride one response without another schema bump.
    Required (no default) so the OpenAPI schema marks it as
    always-present and the generated Go client gets a plain slice
    instead of a pointer — same convention as
    :class:`~meho_backplane.operations.ingest.payload.ConnectorReviewPayload.groups`.
    """

    warnings: list[EditOpWarning]


#: Lifecycle of an async ingest job. Mirrors
#: :data:`~meho_backplane.operations.ingest.jobs.IngestJobStatus` so
#: the Pydantic projection and the internal dataclass share one
#: spelling; the route layer projects ``IngestJob`` rows through the
#: response models defined below.
#:
#: ``degraded`` (G0.24) is terminal-but-not-
#: green: the pipeline ran to completion yet persisted nothing the
#: dispatcher can resolve, so the job carries both ``ingestion`` counts
#: and a structured ``error_class`` (``ingested_not_dispatchable``).
IngestJobStatusLiteral = Literal["running", "succeeded", "failed", "degraded"]


class IngestJobHandle(BaseModel):
    """Response body for ``POST /api/v1/connectors/ingest`` (HTTP 202).

    Returned when the route fires the pipeline off the request thread
    (the default; ``async=false`` switches to the legacy blocking
    :class:`IngestResponse` at HTTP 200). Carries the freshly-minted
    ``job_id``, the current ``status`` (always ``"running"`` here),
    and a relative ``poll_url`` the operator's client can follow to
    inspect progress.

    The shape is deliberately small -- two strings + a URL -- because
    every meaningful field lives on the polling response
    (:class:`IngestJobStatusResponse`). A handle is what you get back
    immediately so the request that started the work can return
    inside the kubelet liveness-probe deadline (escape hatch must
    not crash the pod, per G0.16-T1 / RDC #771 Finding 20).
    """

    model_config = ConfigDict(frozen=True)

    job_id: UUID
    status: IngestJobStatusLiteral
    poll_url: str = Field(min_length=1, max_length=2048)


class IngestJobStatusResponse(BaseModel):
    """Response body for ``GET /api/v1/connectors/ingest/jobs/{job_id}``.

    Mirrors the in-memory
    :class:`~meho_backplane.operations.ingest.jobs.IngestJob` row,
    projecting it into a Pydantic-typed shape the route returns.
    Three field clusters:

    * **Identity** -- ``job_id`` + the originator's request descriptors
      (``catalog_entry`` / ``product`` / ``version`` / ``impl_id`` /
      ``spec_uris``). Echo so the polling caller doesn't need to
      correlate against their own state.
    * **Lifecycle** -- ``status`` + ``started_at`` + optional
      ``ended_at``. Status moves ``running`` → one of ``succeeded`` /
      ``degraded`` / ``failed`` exactly once. ``phase`` is the step the
      job is on (``parse`` → ``register`` → ``grouping``) and
      ``phase_started_at`` is when that step started (#5786), so a slow
      import can be told from a stuck one. A finished job keeps the step
      it ended in.
    * **Result vs error** -- keyed on status. ``succeeded`` populates
      ``ingestion`` (with optional ``grouping``) and leaves ``error``
      ``None``; ``failed`` populates ``error`` / ``error_class`` and
      leaves ``ingestion`` ``None`` (the pipeline raised, no result).
      ``degraded`` populates **both** — the pipeline returned a result
      (so ``ingestion`` carries the counts that landed) but a
      postcondition found it non-dispatchable (so ``error`` /
      ``error_class`` carry the reason). ``running`` leaves them ``None``
      so polling clients branch on ``status`` rather than presence.

    ``error`` is the capped message; ``error_class`` is the structured
    discriminator -- the Python exception class name for ``failed``
    (``VersionMismatchError`` vs ``LlmClientUnavailable``), or the fixed
    ``ingested_not_dispatchable`` token for ``degraded`` -- so agents
    branch without parsing prose. The structured 422 envelopes the
    synchronous ingest path used to return (the error-shape convention's
    classifier + ``detail`` body) are NOT available off the request
    thread; the polling response is the new error surface for the async
    path.
    """

    model_config = ConfigDict(frozen=True)

    job_id: UUID
    status: IngestJobStatusLiteral
    catalog_entry: str | None = None
    product: str | None = None
    version: str | None = None
    impl_id: str | None = None
    spec_uris: list[str] = Field(default_factory=list)
    started_at: float
    ended_at: float | None = None
    phase: IngestJobPhase = Field(
        description=(
            "The step the job is on: parse (read and check the API files), "
            "register (write the operations), grouping (the language model "
            "groups the operations). A finished job keeps the step it ended in."
        ),
    )
    # ``format: double`` makes generated clients keep full precision; a
    # 32-bit float rounds an epoch time to about two minutes.
    phase_started_at: float = Field(
        description="When the current step started (epoch seconds).",
        json_schema_extra={"format": "double"},
    )
    ingestion: IngestionResultModel | None = None
    grouping: GroupingResultModel | None = None
    error: str | None = None
    error_class: str | None = None
