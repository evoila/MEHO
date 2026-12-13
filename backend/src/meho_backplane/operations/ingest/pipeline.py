# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

# code-quality-allow: file-size — the end-to-end ingestion-pipeline service
# (parse + register + grouping phases, dry-run, and the connector-list query
# helper) bundled as one cohesive service; already over the line-count limit on
# origin/main. This change only threads the op-allowlist dropped-op counts
# through the dry-run + aggregation + API projection (security review T3-F01).

"""End-to-end ingestion-pipeline service + connector-list query helper.

This module bundles the three T1 / T2 / T3 stages into one
service-layer entry point the REST router (T6,
:mod:`meho_backplane.api.v1.connectors_ingest`), CLI verbs (T5), and
admin MCP tools (T7) all consume:

* :class:`IngestionPipelineService` — orchestrates parse →
  ``register_ingested_operations`` → ``run_llm_grouping`` for a
  ``(product, version, impl_id)`` connector triple ingesting one or
  more OpenAPI specs.
* :func:`list_ingested_connectors` — aggregates
  :class:`~meho_backplane.db.models.OperationGroup` rows into one
  :class:`~meho_backplane.operations.ingest.api_schemas.ConnectorListItem`
  per visible connector.

Both surfaces are tenant-scoped at construction time: the service is
built from an :class:`Operator` and every operation acts on either
``tenant_id == operator.tenant_id`` or ``tenant_id is None`` (built-in
scope, which needs ``platform_admin``). Cross-tenant probes
raise :class:`ConnectorNotFoundError` — the same conflation
:class:`ReviewService` uses to keep the operator-facing failure
surface uniform.

LLM-client injection
--------------------

The grouping pass requires an :class:`LlmClient` Protocol
implementation. The production adapter ships and is wired at FastAPI
lifespan startup (#1386):
:func:`~meho_backplane.operations.ingest.build_anthropic_ingest_llm_client`
is installed via :func:`set_llm_client_factory`
(:mod:`meho_backplane.api.v1.connectors_ingest`), reading
``settings.anthropic_api_key`` (the same key the agent runtime uses)
into a real Anthropic Messages-API client. To keep T6's REST surface
workable in tests as well, the pipeline accepts an injectable factory
at construction time; the fail-closed default factory raises
:class:`LlmClientUnavailable` so calling
``POST /api/v1/connectors/ingest`` against a backplane that configured
no key returns 503 rather than crashing. Sibling tests inject their
own deterministic stub via
``IngestionPipelineService(..., llm_client_factory=...)``; the
CLI / REST / MCP surfaces all read the same lifespan-wired factory,
so ``meho connector ingest --catalog <product>/<version>`` groups for
real on a deploy with ``ANTHROPIC_API_KEY`` set and fails closed with
503 on one without. See G0.18-T7 (#1360) for the prior build-time-only
framing this replaces.

Multi-spec merge
----------------

A single :meth:`IngestionPipelineService.ingest` call processes a
list of :class:`SpecSource` entries. Each spec is parsed and upserted
under the same connector triple with the spec's ``uri`` as the
``spec_source`` tag (see
:func:`register_ingested_operations`'s docstring for the tagging
contract). Counts in the returned :class:`IngestionResult` aggregate
across all specs in the request.

Dry run
-------

``dry_run=True`` runs the register phase of the real import in one
database session and rolls it back (``_run_dry_run``). So it gives the
answer the real import would give: the same refusal, or the same
counts. It writes nothing, registers no connector class, computes no
embedding and runs no LLM grouping, so the response carries
``grouping=None`` and ``ingestion.connector_registered=False``.
"""

from __future__ import annotations

import asyncio
import dataclasses
import re
from collections.abc import Callable, Sequence
from datetime import UTC, datetime
from typing import Literal
from uuid import UUID

import structlog
from packaging.version import InvalidVersion, Version
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from meho_backplane.audit_cutover import note_preview
from meho_backplane.auth.operator import Operator
from meho_backplane.connectors._shared.log_host import spec_source_for_log
from meho_backplane.connectors.profile import AuthSchemeName, ExecutionProfile
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.operations._ingested_owner import assert_ingest_target_accepts
from meho_backplane.operations.ingest._internals import (
    OP_CROSS_TENANT_INGEST,
    write_audit_row,
)
from meho_backplane.operations.ingest._llm_grouping_internals import (
    DEFAULT_GROUPING_BATCH_SIZE,
    DEFAULT_MAX_GROUPS,
    DEFAULT_MIN_GROUPS,
    LlmClient,
    build_connector_id,
    load_unassigned_ops,
)
from meho_backplane.operations.ingest.api_schemas import (
    AffectedSensorModel,
    DroppedOpModel,
    GroupingResultModel,
    GroupSummaryModel,
    IngestionResultModel,
    RefusedOpModel,
    SafetyChangeModel,
    SpecSource,
)
from meho_backplane.operations.ingest.catalog import (
    attributes_overlay_for,
    info_version_matches_compatibility,
)
from meho_backplane.operations.ingest.connector_registration import (
    check_product_round_trips,
)
from meho_backplane.operations.ingest.exceptions import (
    ImplIdEndsInDigitsError,
    LlmOutputInvalid,
    VersionMismatchError,
)
from meho_backplane.operations.ingest.group_attributes import refresh_group_marks
from meho_backplane.operations.ingest.ingest_profile import build_ingest_execution_profile
from meho_backplane.operations.ingest.job_phase import report_ingest_phase
from meho_backplane.operations.ingest.llm_groups import (
    GroupingResult,
    run_llm_grouping,
)
from meho_backplane.operations.ingest.login_setup import LOGIN_SETUP_APPLIED, LoginSetupOutcome
from meho_backplane.operations.ingest.openapi import (
    ParsedSpecProvenance,
    parse_openapi_with_provenance,
    read_spec_info_version,
)
from meho_backplane.operations.ingest.register_ingested import (
    IngestionResult,
    SafetyChange,
    register_ingested_specs,
)
from meho_backplane.operations.ingest.schemas import EndpointDescriptorProto
from meho_backplane.operations.ingest.service import ReviewService
from meho_backplane.operations.ingest.source_replacement import (
    SourceClaim,
    ensure_one_decision_per_source,
    ensure_person_may_replace,
    stored_specs,
)
from meho_backplane.operations.ingest.version_labels import (
    assert_version_label_known,
    rules_label,
)
from meho_backplane.retrieval.embedding import EMBEDDING_DIMENSION, EmbeddingService

__all__ = [
    "IngestionPipelineResult",
    "IngestionPipelineService",
    "LlmClientFactory",
    "LlmClientUnavailable",
    "default_llm_client_factory",
]

_log = structlog.get_logger(__name__)


class _DryRunEmbedding(EmbeddingService):
    """Gives a zero vector for every text and loads no model.

    A dry run rolls back every row it builds, so the slow embedding
    step would be wasted work. The counts do not depend on it: an
    existing row is skipped or updated by the hash of its text, not by
    its vector.
    """

    def __init__(self) -> None:
        # The base class loads its model on the first encode only, and
        # :meth:`encode_one` below never asks for it.
        super().__init__(model_name="dry-run-zero-vector", cache_dir="")

    async def encode_one(self, text: str) -> list[float]:
        return [0.0] * EMBEDDING_DIMENSION


class LlmClientUnavailable(RuntimeError):  # noqa: N818 -- "Unavailable" reads better than "Error" in the 503 detail message
    """Raised when an LLM client is required but no factory is configured.

    The chassis ships :class:`IngestionPipelineService` with a
    default-fail factory so a misconfigured deployment surfaces here
    rather than crashing partway through the grouping pass. The REST
    layer maps this onto HTTP 503 (Service Unavailable); the CLI / MCP
    sibling tasks render their own operator-facing error.
    """


#: Type alias for the LLM-client factory the pipeline uses.
#:
#: A factory rather than a singleton instance so the chassis can lazy-
#: build the client (e.g. after :func:`Settings.cache_clear` in tests)
#: and so each ingest call can get a fresh client when the
#: implementation pins per-call retry state. The default factory
#: raises :class:`LlmClientUnavailable`.
LlmClientFactory = Callable[[], LlmClient]


def default_llm_client_factory() -> LlmClient:
    """Fail-closed default for when no LLM-client factory is injected.

    Public so that sibling consumers (REST routes at T6, CLI verbs at
    T5, admin MCP tools at T7) can import the same fallback factory
    from :mod:`meho_backplane.operations.ingest` without reaching
    across the underscore boundary.

    This is the *unwired* fallback. Production deploys override it at
    FastAPI lifespan startup (#1386):
    :func:`~meho_backplane.operations.ingest.build_anthropic_ingest_llm_client`
    is installed via
    :func:`meho_backplane.api.v1.connectors_ingest.set_llm_client_factory`,
    reusing ``settings.anthropic_api_key``. This default is what runs
    only when an :class:`IngestionPipelineService` is constructed with
    no explicit factory and the lifespan wiring has not run (CI / unit
    tests, which inject their own deterministic stub instead).
    """
    raise LlmClientUnavailable(
        "no LLM client configured for spec-ingestion grouping; this is "
        "the fail-closed default that runs when no factory was injected "
        "and FastAPI lifespan startup did not wire one. Tests inject a "
        "deterministic stub via "
        "IngestionPipelineService(..., llm_client_factory=...); "
        "production deploys wire build_anthropic_ingest_llm_client at "
        "lifespan startup (#1386) — if you hit this on a real deploy, "
        "lifespan startup did not run or ANTHROPIC_API_KEY drove a "
        "different LlmClientUnavailable from the production factory.",
    )


#: Outcome of one :func:`_classify_version_match` call.
#:
#: * ``"exact"`` — the operator's label is the spec's ``info.version``
#:   verbatim, normalises to the same PEP 440 :class:`Version`, or is a
#:   release-tuple prefix of the spec's version (``spec=9.0.3``,
#:   ``label=9.0`` / ``9`` all qualify). Proceed without comment.
#: * ``"compatible"`` — the two share a major version but differ
#:   inside it (``spec=9.0.3``, ``label=9.1``). The resolver's tie-
#:   break math (``>=N.0,<N+1.0`` per major) treats both as the same
#:   compatibility band; ingest proceeds and emits a structured
#:   ``connector_ingest_version_drift`` log event.
#: * ``"incompatible"`` — different major versions (``spec=7.0.x``,
#:   ``label=9.0``), or one of the two strings is non-PEP-440 and
#:   doesn't match verbatim. Fail-closed with
#:   :class:`VersionMismatchError`.
_VersionMatch = Literal["exact", "compatible", "incompatible"]


def _classify_version_match(spec_version: str, label_version: str) -> _VersionMatch:
    """Compare a spec's ``info.version`` against an operator-supplied label.

    The semantics mirror the runtime resolver in
    :mod:`meho_backplane.connectors.resolver` — a spec's ``9.0.3``
    belongs to the ``>=9.0,<10.0`` band, so any label that
    parses to a :class:`packaging.version.Version` in that band is
    "compatible" enough to proceed; mismatched major versions never
    are. Verbatim string equality is checked first so non-PEP-440
    strings (vendor product codenames like ``"acme-2024Q3"``) still
    pass when the operator types them identically.

    Args:
        spec_version: ``info.version`` from the parsed OpenAPI spec.
        label_version: The operator-supplied
            :attr:`IngestRequest.version` label.

    Returns:
        ``"exact"`` / ``"compatible"`` / ``"incompatible"`` per the
        :class:`_VersionMatch` table.
    """
    if spec_version == label_version:
        return "exact"
    try:
        spec_v = Version(spec_version)
        label_v = Version(label_version)
    except InvalidVersion:
        # At least one side is non-PEP-440. We already ruled out a
        # verbatim string match above, so the label cannot be
        # confidently classified as compatible — fail-closed and let
        # the operator either correct the label or downgrade the spec.
        return "incompatible"
    if spec_v == label_v:
        # PEP 440 normalisation: e.g. Version("1") == Version("1.0").
        return "exact"
    # Release-tuple prefix match: spec=9.0.3, label=9.0 → ("9", "0")
    # is a prefix of ("9", "0", "3"). Order matters — the label is
    # the operator's coarser label, so its release tuple must be a
    # prefix of the spec's. The reverse (label=9.0.3, spec=9.0)
    # falls through to the compatible / incompatible bands.
    if spec_v.release[: len(label_v.release)] == label_v.release:
        return "exact"
    # Same major version → compatible band.
    if spec_v.release and label_v.release and spec_v.release[0] == label_v.release[0]:
        return "compatible"
    return "incompatible"


def _build_spec_label_mismatch(
    *,
    requested_version: str,
    mismatches: list[tuple[str, str | None]],
) -> VersionMismatchError:
    """Construct the ``spec_label_mismatch`` exception with an operator-facing suggestion.

    Picks the first mismatching spec's ``info.version`` as the
    suggested correction — for the common single-spec case it's the
    exact value the operator should re-ingest under; for the multi-
    spec case it nudges them toward inspection of the listed bundle.
    """
    _, primary_spec_version = mismatches[0]
    suggestion = (
        f"either re-ingest under version={primary_spec_version!r} "
        f"to match the spec, or supply specs whose info.version "
        f"matches version={requested_version!r}"
        if primary_spec_version is not None
        else None
    )
    return VersionMismatchError(
        kind="spec_label_mismatch",
        requested_version=requested_version,
        spec_info_versions=mismatches,
        suggestion=suggestion,
    )


def _check_multi_spec_consistency(
    *,
    per_spec: list[tuple[str, str | None]],
    requested_version: str,
) -> None:
    """Verify every supplied spec declares a compatible major version.

    Only meaningful when at least two specs declare an
    ``info.version``; single-spec ingests and ingests where most
    specs omit ``info.version`` slip past without comment.

    Specs whose ``info.version`` isn't PEP 440 parseable contribute
    a ``hash(version)`` sentinel to the majors set so two identical
    vendor codenames cluster together; the rare hash collision is
    harmless because the operator-facing message lists both raw
    values for diagnosis regardless of which branch fired.
    """
    declared = [(uri, version) for uri, version in per_spec if version is not None]
    if len(declared) < 2:
        return
    majors: set[int] = set()
    for _, version in declared:
        try:
            parsed = Version(version)
        except InvalidVersion:
            majors.add(hash(version))
            continue
        if parsed.release:
            majors.add(parsed.release[0])
    if len(majors) > 1:
        raise VersionMismatchError(
            kind="multi_spec_inconsistent",
            requested_version=requested_version,
            spec_info_versions=declared,
        )


def _safety_change_to_model(change: SafetyChange) -> SafetyChangeModel:
    """Project one dataclass :class:`SafetyChange` into its wire model (#2702)."""
    return SafetyChangeModel(
        op_id=change.op_id,
        old_safety_level=change.old_safety_level,
        new_safety_level=change.new_safety_level,
        affected_sensors=[
            AffectedSensorModel(id=sensor.id, name=sensor.name, tenant_id=sensor.tenant_id)
            for sensor in change.affected_sensors
        ],
    )


class GroupingPhaseFailedError(Exception):
    """The T3 grouping phase raised after the T2 register phase committed.

    The pipeline runs register (T2) and LLM grouping (T3) in two
    independent transactions: :meth:`_run_register_phase` commits per-spec
    before :meth:`_run_grouping_phase` opens its own session (see
    :meth:`_dispatch_real_run`). So when grouping raises, only the grouping
    session rolled back — the connector is already registered and
    dispatchable. Collapsing that outcome into a bare ``failed`` async-job
    row misleads operators into thinking the whole ingest failed (#3685).

    :meth:`_dispatch_real_run` wraps the grouping call and re-raises any
    grouping-phase exception as this type, carrying the **committed**
    register :class:`IngestionResult` and the ``connector_id``. The
    async-job layer (:func:`~meho_backplane.operations.ingest.jobs.run_ingest_job`)
    catches it and reconciles the run as ``degraded`` — "registered,
    grouping failed" — preserving the durable register counts and a
    structured reason instead of a flat ``failed``.

    Attributes
    ----------
    connector_id:
        Operator-facing identifier of the connector whose grouping failed.
    ingestion:
        The register phase's committed :class:`IngestionResult` — the
        counts that are durable despite the grouping rollback.
    cause:
        The underlying grouping-phase exception, also chained via
        ``raise ... from cause`` so the traceback is preserved.

    Inherits from :class:`Exception` directly (not :class:`ValueError`) so
    callers can ``except GroupingPhaseFailedError`` precisely; it is an
    internal control-flow signal between the pipeline and the async-job
    reconciler, never an operator-input error.
    """

    def __init__(
        self,
        *,
        connector_id: str,
        ingestion: IngestionResult,
        cause: BaseException,
    ) -> None:
        self.connector_id = connector_id
        self.ingestion = ingestion
        self.cause = cause
        super().__init__(
            f"grouping phase failed for connector_id={connector_id!r} after the "
            f"register phase committed (inserted={ingestion.inserted_count}, "
            f"updated={ingestion.updated_count}, skipped={ingestion.skipped_count}); "
            f"the connector is registered and dispatchable but its ingested "
            f"operations were not grouped: {type(cause).__name__}: {cause}"
        )


class IngestionPipelineResult:
    """Bundled result of one :meth:`IngestionPipelineService.ingest` call.

    Carries the aggregated :class:`IngestionResult` (counts summed
    across every spec in the request) and the
    :class:`GroupingResult` for the single grouping pass that runs
    after all specs are upserted. ``grouping`` is ``None`` for the
    dry-run path.

    Not a frozen :class:`dataclass` because the route layer projects
    it into :class:`IngestionResultModel` / :class:`GroupingResultModel`
    before returning to the client; the intermediate shape is
    internal.
    """

    __slots__ = ("connector_id", "grouping", "ingestion")

    def __init__(
        self,
        *,
        connector_id: str,
        ingestion: IngestionResult,
        grouping: GroupingResult | None,
    ) -> None:
        self.connector_id = connector_id
        self.ingestion = ingestion
        self.grouping = grouping

    def to_api_models(self) -> tuple[IngestionResultModel, GroupingResultModel | None]:
        """Project to the Pydantic models the REST routes return.

        Returns ``(ingestion_model, grouping_model_or_none)``. The
        connector_id is echoed onto both inner models so callers
        round-tripping the response see the same identifier they
        sent in.
        """
        ingestion_model = IngestionResultModel(
            connector_id=self.connector_id,
            inserted_count=self.ingestion.inserted_count,
            updated_count=self.ingestion.updated_count,
            skipped_count=self.ingestion.skipped_count,
            connector_registered=self.ingestion.connector_registered,
            operations_grouped=self.ingestion.operations_grouped,
            safety_changes=[
                _safety_change_to_model(change) for change in self.ingestion.safety_changes
            ],
            dropped_count=self.ingestion.dropped_count,
            dropped_ops=[
                DroppedOpModel(method=dropped.method, path=dropped.path)
                for dropped in self.ingestion.dropped_ops
            ],
            login_setup=self.ingestion.login_setup,
            refused_ops=[
                RefusedOpModel(op_id=refused.op_id, reason=refused.reason)
                for refused in self.ingestion.refused_ops
            ],
        )
        grouping_model: GroupingResultModel | None = None
        if self.grouping is not None:
            grouping_model = GroupingResultModel(
                connector_id=self.grouping.connector_id,
                groups_created=self.grouping.groups_created,
                operations_assigned=self.grouping.operations_assigned,
                operations_unassigned=self.grouping.operations_unassigned,
                unassigned_op_ids=list(self.grouping.unassigned_op_ids),
                llm_call_count=self.grouping.llm_call_count,
                llm_duration_ms=self.grouping.llm_duration_ms,
                groups=[
                    GroupSummaryModel(
                        group_key=g.group_key,
                        created=g.created,
                        operations_added=g.operations_added,
                        typed_operation_count=g.typed_operation_count,
                        composite_operation_count=g.composite_operation_count,
                        ingested_operation_count=g.ingested_operation_count,
                    )
                    for g in self.grouping.groups
                ],
            )
        return ingestion_model, grouping_model


class IngestionPipelineService:
    """Orchestrates the T1 → T2 → T3 ingestion pipeline for one connector.

    Built per-request from the route's
    :class:`~meho_backplane.auth.operator.Operator` so the service-
    level audit rows the T2 / T3 helpers write carry the originating
    operator's identity. The same instance can also be re-used by the
    CLI verbs (T5) and admin MCP tools (T7); both pass their own
    :class:`Operator` at construction.

    Tenant scoping: :meth:`ingest` optionally takes an explicit
    ``tenant_id`` (``None`` → built-in scope). A built-in ingest needs
    ``platform_admin``: the rows it writes are shared by every tenant,
    the same rule the enable / disable / edit / delete paths of
    :class:`~meho_backplane.operations.ingest.service.ReviewService`
    apply. Tenant-curated ingests are gated on a match between the
    requested ``tenant_id`` and the operator's tenant, unless the
    operator holds ``platform_admin`` (#3800 — a platform operator
    seeding a connector row for another tenant). Mismatches raise
    :class:`PermissionError`, which the REST router maps onto HTTP 403.

    LLM-client factory: pass a custom factory to inject a test stub or
    a production adapter once one lands. The default fail-closed
    factory keeps misconfigured deployments loud.
    """

    def __init__(
        self,
        operator: Operator,
        *,
        sessionmaker: async_sessionmaker[AsyncSession] | None = None,
        llm_client_factory: LlmClientFactory = default_llm_client_factory,
        embedding_service: EmbeddingService | None = None,
    ) -> None:
        self._operator = operator
        self._explicit_sessionmaker = sessionmaker
        self._llm_client_factory = llm_client_factory
        self._embedding_service = embedding_service

    def _sessionmaker(self) -> async_sessionmaker[AsyncSession]:
        """Resolve the sessionmaker lazily — see
        :meth:`ReviewService._sessionmaker` for the same shape.
        """
        if self._explicit_sessionmaker is not None:
            return self._explicit_sessionmaker
        return get_sessionmaker()

    def authorize_scope(self, tenant_id: UUID | None) -> None:
        """Mirror :meth:`ReviewService._authorize_scope` for ingest paths.

        A built-in ingest (``tenant_id`` ``None``) requires
        ``platform_admin``. A built-in connector's rows are shared by
        every tenant, and a second ingest of an existing built-in
        connector updates those rows in place, so the write is a
        platform action like enable, disable, edit and delete. A
        tenant_admin who wants their own copy ingests into their own
        tenant. Tenant-curated ingests require the operator's
        tenant_id to match. Raises :class:`PermissionError` on a
        violation.

        The one exception (#3800): an operator with ``platform_admin``
        may ingest into another tenant. This only happens when the
        caller names that tenant explicitly — ``None`` still means the
        built-in scope, never "some other tenant". :meth:`ingest`
        writes a :data:`OP_CROSS_TENANT_INGEST` audit row for such a
        write before any row lands.

        Public because it is the single tenant-scope predicate for
        ingest writes, checked at two layers on purpose: the REST
        route calls it eagerly *before* minting the async job row
        (#2208 — otherwise a foreign ``tenant_id`` got a 202 plus a
        failed job minted under the foreign scope, unpollable by the
        caller), and :meth:`ingest` re-runs it as defence-in-depth so
        the CLI / MCP siblings that hit the service layer directly
        get the same isolation even if they skip the route gate.
        """
        if tenant_id is None:
            if not self._operator.platform_admin:
                raise PermissionError(
                    "built-in connector ingest requires platform_admin: "
                    "a built-in connector's rows are shared by every tenant; "
                    "pass your own tenant_id for a tenant-scoped ingest",
                )
            return
        if tenant_id != self._operator.tenant_id and not self._operator.platform_admin:
            raise PermissionError(
                f"operator tenant_id={self._operator.tenant_id} cannot ingest into "
                f"tenant_id={tenant_id}",
            )

    def _validate_spec_versions(
        self,
        *,
        specs: Sequence[SpecSource],
        requested_version: str,
        log: structlog.stdlib.BoundLogger,
        spec_info_versions_compatible: tuple[str, ...] | None = None,
    ) -> None:
        """Cross-check operator-supplied ``version`` against every spec's ``info.version``.

        Three guards in one pass:

        1. Each spec's ``info.version`` is read via
           :func:`read_spec_info_version`. It has no DB hits, but it
           downloads and parses the whole spec, so :meth:`ingest` calls
           this method in a worker thread (``asyncio.to_thread``).
        2. Each parsed ``info.version`` is classified against the
           operator's label via :func:`_classify_version_match`. An
           ``incompatible`` outcome raises
           :class:`VersionMismatchError` with ``kind="spec_label_mismatch"``;
           a ``compatible`` outcome emits a structured
           ``connector_ingest_version_drift`` event and proceeds.
        3. After collecting every spec's ``info.version``, the bundle
           is checked for internal consistency: two specs sharing a
           major version are fine (same connector triple); two specs
           disagreeing on the major version are not, and raise
           :class:`VersionMismatchError` with
           ``kind="multi_spec_inconsistent"``.

        Specs missing ``info.version`` entirely contribute ``None`` to
        the collected list; they're skipped for the cross-check
        (older specs without ``info.version`` can still be ingested
        under whatever label).

        The cross-check runs early — before the parser does the full
        operation walk — so an obviously-misclassified ingest fails
        in milliseconds rather than after we've spent CPU parsing a
        2,000-op spec.

        ``spec_info_versions_compatible`` is the catalog row's opt-in
        compatibility range (G0.16-T5 #1307). When non-``None``,
        per-spec classification bypasses the verbatim/major-band check
        for any spec whose ``info.version`` matches a pattern in the
        range — the catalog has explicitly declared its label
        (e.g. ``"3"`` for gh-rest) decouples from the spec's
        documentation version (``"1.1.4"`` and growing on
        ``rest-api-description``). The multi-spec consistency pass
        still runs over the per-spec list so two specs whose
        ``info.version`` values fall in different majors still trip
        ``multi_spec_inconsistent`` — the opt-in only widens the
        label-vs-spec axis.
        """
        per_spec, mismatches = self._classify_per_spec(
            specs=specs,
            requested_version=requested_version,
            log=log,
            spec_info_versions_compatible=spec_info_versions_compatible,
        )
        if mismatches:
            raise _build_spec_label_mismatch(
                requested_version=requested_version, mismatches=mismatches
            )
        _check_multi_spec_consistency(per_spec=per_spec, requested_version=requested_version)

    @staticmethod
    def _classify_per_spec(
        *,
        specs: Sequence[SpecSource],
        requested_version: str,
        log: structlog.stdlib.BoundLogger,
        spec_info_versions_compatible: tuple[str, ...] | None = None,
    ) -> tuple[list[tuple[str, str | None]], list[tuple[str, str | None]]]:
        """Read each spec's ``info.version`` and bucket the outcome.

        Returns ``(per_spec, mismatches)``: every spec contributes one
        ``(uri, info_version_or_none)`` row to ``per_spec`` (used by
        the multi-spec consistency pass); ``mismatches`` lists only
        the rows whose ``info.version`` was incompatible with the
        operator's label.

        ``spec_info_versions_compatible`` (G0.16-T5 #1307) flips the
        label-vs-spec check off for any spec whose ``info.version``
        matches a catalog-declared pattern. When the bypass fires we
        emit ``connector_ingest_version_label_decoupled`` so the
        structured-log trail still shows the decision and the values
        that flowed through it.
        """
        per_spec: list[tuple[str, str | None]] = []
        mismatches: list[tuple[str, str | None]] = []
        for spec in specs:
            info_version = read_spec_info_version(spec.download_address, content=spec.content)
            per_spec.append((spec.uri, info_version))
            if info_version is None:
                # No info.version → no cross-check possible. Operators
                # ingesting older specs without ``info.version`` keep
                # working; document this loudly so the audit trail
                # shows we skipped a check rather than passed one.
                log.info(
                    "connector_ingest_version_check_skipped",
                    spec_source=spec_source_for_log(spec.uri),
                    reason="spec_info_version_missing",
                )
                continue
            if spec_info_versions_compatible and info_version_matches_compatibility(
                info_version, spec_info_versions_compatible
            ):
                # Catalog opted in to label-vs-spec decoupling and the
                # spec's info.version is inside the declared band. Skip
                # both the label-vs-spec compare and the drift warning;
                # leave a structured trace so the audit shows that the
                # bypass fired with which patterns and values.
                log.info(
                    "connector_ingest_version_label_decoupled",
                    spec_source=spec_source_for_log(spec.uri),
                    spec_info_version=info_version,
                    requested_version=requested_version,
                    compatibility_patterns=list(spec_info_versions_compatible),
                )
                continue
            match = _classify_version_match(info_version, requested_version)
            if match == "incompatible":
                mismatches.append((spec.uri, info_version))
            elif match == "compatible":
                # Same major, different minor — warn and proceed per the
                # G0.9-T8 contract. The structured event names both
                # values so the operator can decide whether to re-ingest
                # under the corrected label after the fact.
                log.warning(
                    "connector_ingest_version_drift",
                    spec_source=spec_source_for_log(spec.uri),
                    spec_info_version=info_version,
                    requested_version=requested_version,
                    match="compatible",
                )
        return per_spec, mismatches

    async def ingest(
        self,
        *,
        product: str,
        version: str,
        impl_id: str,
        specs: Sequence[SpecSource],
        base_url: str | None = None,
        tenant_id: UUID | None = None,
        dry_run: bool = False,
        spec_info_versions_compatible: tuple[str, ...] | None = None,
        auth_scheme: AuthSchemeName | None = None,
        auth_secret_fields: tuple[str, ...] | None = None,
    ) -> IngestionPipelineResult:
        """Run the full pipeline (parse → register → group) for one connector.

        See the module docstring for the multi-spec merge,
        dry-run, and LLM-client contracts. The return value bundles
        the aggregated :class:`IngestionResult` + the single
        :class:`GroupingResult` for downstream projection into the
        REST response.

        Raises :class:`PermissionError` when the operator's tenancy
        doesn't permit writes to *tenant_id*, and
        :class:`ProductImplIdMismatch` when the supplied ``product``
        does not round-trip its ``connector_id`` (checked here, at the
        single chokepoint every entry point traverses, before any DB
        write or spec fetch — see :meth:`_assert_product_round_trips`),
        and :class:`~meho_backplane.operations._ingested_owner.IngestedOperationsNotAccepted`
        when the name belongs to a connector class that does not accept
        ingested operations (checked right after, also before any write),
        and :class:`~meho_backplane.operations.ingest.version_labels.UnknownVersionLabelError`
        when the label matches none of the known labels of the name (checked
        next, also before any write).
        The parser, registrar, and grouping pass propagate their own
        domain exceptions verbatim — the router catches them at the HTTP
        boundary.

        ``spec_info_versions_compatible`` (G0.16-T5 #1307) is the
        catalog row's opt-in compatibility range. The route resolver
        passes it through for catalog-driven ingests; the
        explicit-quadruple shape leaves it ``None``. When present,
        the spec-vs-label cross-check accepts ``info.version`` values
        inside the declared band even if they differ from the
        operator's ``version`` label.

        ``auth_scheme`` (#2289) is the operator-selected named auth scheme
        for a non-catalog ingest. When set, the register phase synthesises a
        minimal :class:`~meho_backplane.connectors.profile.ExecutionProfile`
        (scheme + ``auth_secret_fields`` names, or the per-scheme defaults)
        and stamps a dispatchable
        :class:`~meho_backplane.connectors.profiled.ProfiledRestConnector`
        under the triple instead of the bare non-dispatchable shim — staged
        behind the #1971 review gate, never auto-enabled. ``None`` keeps the
        historical bare-shim behaviour. Ignored on the ``dry_run`` path (which
        registers nothing).
        """
        self.authorize_scope(tenant_id)
        # From here on each spec's ``uri`` and ``replaces`` are the stored form;
        # only the download reads the typed address (``download_address``).
        specs = await asyncio.to_thread(stored_specs, specs)
        ensure_person_may_replace(self._operator, specs)
        ensure_one_decision_per_source(specs)
        # Round-trip guard runs first — before the spec-vs-label
        # cross-check (which fetches each spec's ``info.version``) and
        # before either dispatch path — so a divergent product is
        # rejected before any spec I/O or DB write, on every entry point
        # that reaches this method (REST / MCP / CLI).
        self._assert_product_round_trips(product=product, version=version, impl_id=impl_id)
        if re.search(r"-\d", impl_id):
            raise ImplIdEndsInDigitsError(product=product, version=version, impl_id=impl_id)
        # The rows would run on the class that serves this name; refuse when
        # that class runs only its own hand-written operations.
        assert_ingest_target_accepts(product=product, version=version, impl_id=impl_id)
        # The rules in code of this name must know the label, or MEHO cannot
        # tell which of them hold (``version_labels``).
        assert_version_label_known(product=product, version=version, impl_id=impl_id)
        connector_id = build_connector_id(product, version, impl_id)
        log = _log.bind(
            connector_id=connector_id,
            spec_count=len(specs),
            dry_run=dry_run,
            tenant_id=str(tenant_id) if tenant_id is not None else None,
            operator_sub=self._operator.sub,
        )

        # Spec-vs-label cross-check runs before either path: even the
        # dry-run path benefits from catching the mistake at the validate
        # boundary rather than letting an operator dry-run a spec that
        # belongs under a different version label and convince themselves
        # the real ingest will work. It runs in a worker thread: reading
        # each spec's ``info.version`` downloads and parses the whole
        # spec, which would otherwise block the event loop (and every
        # other request) for the whole download and parse.
        await asyncio.to_thread(
            self._validate_spec_versions,
            specs=specs,
            requested_version=version,
            log=log,
            spec_info_versions_compatible=spec_info_versions_compatible,
        )

        # A dry run reads the stored operations of the named tenant, so it
        # writes this audit row too, marked as a dry run.
        if tenant_id is not None and tenant_id != self._operator.tenant_id:
            await self._audit_cross_tenant_ingest(
                connector_id=connector_id, tenant_id=tenant_id, dry_run=dry_run
            )

        if dry_run:
            # A dry run changes nothing, so it writes no audit row of an import (#3757).
            note_preview()
            return await self._run_dry_run(
                product=product,
                version=version,
                impl_id=impl_id,
                specs=specs,
                base_url=base_url,
                tenant_id=tenant_id,
                connector_id=connector_id,
                log=log,
            )

        execution_profile = (
            build_ingest_execution_profile(
                product=product,
                version=version,
                auth_scheme=auth_scheme,
                secret_fields=auth_secret_fields,
            )
            if auth_scheme is not None
            else None
        )

        return await self._dispatch_real_run(
            product=product,
            version=version,
            impl_id=impl_id,
            specs=specs,
            base_url=base_url,
            tenant_id=tenant_id,
            connector_id=connector_id,
            log=log,
            execution_profile=execution_profile,
        )

    # ----- private helpers ------------------------------------------------

    async def _audit_cross_tenant_ingest(
        self, *, connector_id: str, tenant_id: UUID, dry_run: bool
    ) -> None:
        """Commit the audit row for a platform-admin ingest into another tenant (#3800).

        The row carries the acting operator (``operator_sub`` and the
        operator's own tenant on the row) and the target tenant in the
        payload. The payload of a dry run also holds ``dry_run: true``.
        It commits before the register phase writes anything, so a
        failed audit write stops the ingest with no rows written.
        """
        payload: dict[str, object] = {
            "connector_id": connector_id,
            "target_tenant_id": str(tenant_id),
            "platform_admin": True,
        }
        if dry_run:
            payload["dry_run"] = True
        async with self._sessionmaker()() as session:
            await write_audit_row(
                session,
                operator_sub=self._operator.sub,
                operator_tenant_id=self._operator.tenant_id,
                op_id=OP_CROSS_TENANT_INGEST,
                payload=payload,
            )
            await session.commit()

    def _assert_product_round_trips(self, *, product: str, version: str, impl_id: str) -> None:
        """Reject a supplied ``product`` that does not round-trip its connector_id.

        G0.27 / T3 (#1817). The ingest write path persists rows and
        scaffolds the auto-shim under the supplied ``product``, but the
        dispatch / discovery surface recovers the product from the
        rendered ``connector_id`` via
        :func:`~meho_backplane.operations._lookup.parse_connector_id`
        (the first hyphen-segment of ``impl_id``). When the two diverge
        the rows land in a namespace no dispatch probe queries — the
        silent non-dispatchable-shadow #1810 exists to eliminate.

        Enforcing it **here** — at the one service-layer chokepoint every
        ingest entry point traverses (the REST route, the
        ``meho_connector_ingest`` MCP tool, the CLI verb) — is what makes
        every caller fail closed identically. The earlier shape guarded
        only the REST boundary, so the MCP tool persisted a divergent
        product whose ``impl_id`` was already served by a hand-coded
        class (``ensure_connector_class_registered``'s deferral branch
        returns without reaching
        :func:`~meho_backplane.connectors.registry.register_connector_v2`'s
        #1816 hard-fail). Raising upstream of that branch closes the hole
        for good.

        Reuses
        :func:`~meho_backplane.connectors.registry.product_impl_id_round_trips`
        so the parse rule is shared with the registration hard-fail: the
        guard is a no-op when ``version`` / ``impl_id`` is empty or the
        parse is lossy (non-digit-leading version), and fires only on a
        lossless parse whose recovered product disagrees.

        ``parse_connector_id`` is imported call-locally (only on the
        raise path) to keep the ``operations.ingest.pipeline`` ->
        ``operations._lookup`` edge off module-import time, mirroring the
        deferral the predicate itself uses.
        """
        check_product_round_trips(product=product, version=version, impl_id=impl_id)

    async def _dispatch_real_run(
        self,
        *,
        product: str,
        version: str,
        impl_id: str,
        specs: Sequence[SpecSource],
        base_url: str | None,
        tenant_id: UUID | None,
        connector_id: str,
        log: structlog.stdlib.BoundLogger,
        execution_profile: ExecutionProfile | None = None,
    ) -> IngestionPipelineResult:
        """Drive the register → group phases for a non-dry-run ingest.

        Extracted from :meth:`ingest` so the public method stays at
        the "validate, dispatch" abstraction level; the per-phase
        log binding + result aggregation lives here.

        ``execution_profile`` (#2289), when set, makes the register phase
        stamp a dispatchable profiled connector under the triple instead of
        the bare shim (see :meth:`_run_register_phase`).
        """
        log.info("ingestion_pipeline_start")
        sessionmaker = self._sessionmaker()
        await report_ingest_phase("register")
        aggregated = await self._run_register_phase(
            product=product,
            version=version,
            impl_id=impl_id,
            specs=specs,
            base_url=base_url,
            tenant_id=tenant_id,
            connector_id=connector_id,
            sessionmaker=sessionmaker,
            execution_profile=execution_profile,
        )
        log.info(
            "ingestion_pipeline_register_complete",
            inserted_count=aggregated.inserted_count,
            updated_count=aggregated.updated_count,
            skipped_count=aggregated.skipped_count,
            connector_registered=aggregated.connector_registered,
        )

        # Grouping reads the descriptor rows the register phase just wrote
        # and writes its OperationGroup rows under the same product. The
        # register phase persists rows under the supplied ``product``,
        # which the ingest route boundary guarantees round-trips its
        # connector_id (G0.27 / T3 #1817), so descriptors and groups agree
        # on the dispatch-canonical spelling every dispatch probe queries.
        # The register phase above already committed (per-spec, in its own
        # session), so an *unexpected* grouping failure here leaves the
        # connector registered and dispatchable — only the grouping session
        # rolls back. Re-raise those as GroupingPhaseFailedError carrying the
        # durable register counts so the async-job layer reconciles the run
        # as ``degraded`` ("registered, grouping failed") rather than a flat
        # ``failed`` (#3685).
        #
        # LlmClientUnavailable (no key wired) and LlmOutputInvalid (bad LLM
        # output) are pass-through: they are the operator-facing grouping-
        # error contract the REST route maps to 503 / 400 and the async job
        # surfaces under their own error_class — wrapping them would break
        # those mappings. ``except Exception`` also deliberately does NOT
        # catch ``asyncio.CancelledError`` (a BaseException): the job
        # watchdog's timeout must still propagate to ``failed`` to keep the
        # job-terminality guarantee.
        await report_ingest_phase("grouping")
        try:
            grouping_result = await self._run_grouping_phase(
                product=product,
                version=version,
                impl_id=impl_id,
                tenant_id=tenant_id,
                sessionmaker=sessionmaker,
            )
        except (LlmClientUnavailable, LlmOutputInvalid):
            raise
        except Exception as exc:
            log.warning(
                "ingestion_pipeline_grouping_failed_after_register",
                error_class=type(exc).__name__,
                inserted_count=aggregated.inserted_count,
                updated_count=aggregated.updated_count,
                skipped_count=aggregated.skipped_count,
            )
            raise GroupingPhaseFailedError(
                connector_id=connector_id,
                ingestion=aggregated,
                cause=exc,
            ) from exc
        log.info(
            "ingestion_pipeline_grouping_complete",
            groups_created=grouping_result.groups_created,
            operations_assigned=grouping_result.operations_assigned,
            operations_unassigned=grouping_result.operations_unassigned,
        )
        return IngestionPipelineResult(
            connector_id=connector_id,
            ingestion=aggregated,
            grouping=grouping_result,
        )

    async def _run_dry_run(
        self,
        *,
        product: str,
        version: str,
        impl_id: str,
        specs: Sequence[SpecSource],
        base_url: str | None,
        tenant_id: UUID | None,
        connector_id: str,
        log: structlog.stdlib.BoundLogger,
    ) -> IngestionPipelineResult:
        """Run the register phase of the real import, then roll it back.

        The dry run parses the specs and calls
        :func:`register_ingested_specs` like :meth:`_run_register_phase`
        does, in one session that is always rolled back. So it runs the
        same checks in the same order, stops with the same refusal (for
        example :exc:`OpIdCollision`), and gives the same counts of
        inserted, updated, skipped and refused operations. Its list of
        safety changes is empty. It writes nothing: no row, no group, no
        stored spec record, no audit row of an import, and it registers
        no connector class. It computes no embedding (a zero vector
        stands in) and does not run the grouping.
        """
        log.info("ingestion_pipeline_dry_run_start")
        parsed = [await self._parse_spec(spec) for spec in specs]
        async with self._sessionmaker()() as session:
            try:
                ingestion = await register_ingested_specs(
                    [(spec.uri, protos) for spec, (protos, _) in zip(specs, parsed, strict=True)],
                    product=product,
                    version=version,
                    impl_id=impl_id,
                    base_url=base_url,
                    tenant_id=tenant_id,
                    session=session,
                    embedding_service=_DryRunEmbedding(),
                    register_shim=False,
                    operator=self._operator,
                    claims=[
                        SourceClaim(
                            uri=provenance.uri,
                            sha256=provenance.sha256,
                            origin=provenance.origin,
                            replaces=spec.replaces,
                        )
                        for spec, (_protos, provenance) in zip(specs, parsed, strict=True)
                    ],
                )
            finally:
                await session.rollback()
        ingestion = dataclasses.replace(ingestion, safety_changes=())
        log.info(
            "ingestion_pipeline_dry_run_complete",
            inserted_count=ingestion.inserted_count,
            updated_count=ingestion.updated_count,
            skipped_count=ingestion.skipped_count,
            refused_count=len(ingestion.refused_ops),
        )
        return IngestionPipelineResult(
            connector_id=connector_id,
            ingestion=ingestion,
            grouping=None,
        )

    async def _run_register_phase(
        self,
        *,
        product: str,
        version: str,
        impl_id: str,
        specs: Sequence[SpecSource],
        base_url: str | None,
        tenant_id: UUID | None,
        connector_id: str,
        sessionmaker: async_sessionmaker[AsyncSession],
        execution_profile: ExecutionProfile | None = None,
    ) -> IngestionResult:
        """Parse + register every spec under the same connector triple.

        An import is one whole. Every spec is parsed first. Then the
        descriptor rows of all specs are written in one transaction, which
        commits once after the last spec. So a refusal of any spec (a bad
        declared attribute, an op id another spec owns) rolls back every
        spec: no row, no cleared mark, no audit row of the import. Each
        :func:`register_ingested_operations` call attaches its own
        ``spec:<uri>`` tag to the row. In the same transaction, under the
        connector lock, each spec's durable provenance — sha256 over
        the raw bytes, ``fetched`` / ``inline`` / ``shipped`` origin,
        operator, timestamp — is stored, keyed on ``(triple, uri, scope)`` so
        a re-ingest updates the row rather than duplicating it. A spec whose
        file is the same as an earlier source's (same sha256), or that names
        the earlier source it replaces, updates that source's rows and
        stores its new address
        (:mod:`~meho_backplane.operations.ingest.source_replacement`).
        The aggregated counts roll up every spec's individual result.
        ``connector_registered`` is ``True`` when ANY
        spec triggered the auto-shim registration — on a fresh connector
        the first spec flips it, subsequent specs see it already there.

        When ``execution_profile`` is set (#2289 — the operator selected a
        named ``auth_scheme``), the per-spec calls skip the bare-shim
        registration (``register_shim=False``) and, after every spec's rows
        land, a dispatchable
        :class:`~meho_backplane.connectors.profiled.ProfiledRestConnector`
        synthesised from the profile is stamped under the triple via
        :meth:`ReviewService.record_ingested_login_setup`. Stamping registers
        the class but never enables an op — the ``review_status='staged'`` gate
        stays the interlock. ``login_setup`` on the result says what
        happened to it, and ``connector_registered`` is ``True`` when the
        scope's calls use the new class (``"registered"`` or ``"replaced"``).
        """
        register_shim = execution_profile is None
        parsed = [await self._parse_spec(spec) for spec in specs]
        registered = await register_ingested_specs(
            [(spec.uri, protos) for spec, (protos, _provenance) in zip(specs, parsed, strict=True)],
            product=product,
            version=version,
            impl_id=impl_id,
            base_url=base_url,
            tenant_id=tenant_id,
            sessionmaker=sessionmaker,
            embedding_service=self._embedding_service,
            register_shim=register_shim,
            operator=self._operator,
            claims=[
                SourceClaim(
                    uri=provenance.uri,
                    sha256=provenance.sha256,
                    origin=provenance.origin,
                    replaces=spec.replaces,
                )
                for spec, (_protos, provenance) in zip(specs, parsed, strict=True)
            ],
        )
        login_setup: LoginSetupOutcome | None = None
        connector_registered = registered.connector_registered

        if execution_profile is not None:
            login_setup = await self._stamp_profiled_connector(
                product=product,
                version=version,
                impl_id=impl_id,
                connector_id=connector_id,
                tenant_id=tenant_id,
                execution_profile=execution_profile,
                sessionmaker=sessionmaker,
            )
            connector_registered = login_setup in LOGIN_SETUP_APPLIED or connector_registered

        return dataclasses.replace(
            registered, connector_registered=connector_registered, login_setup=login_setup
        )

    @staticmethod
    async def _parse_spec(
        spec: SpecSource,
    ) -> tuple[list[EndpointDescriptorProto], ParsedSpecProvenance]:
        """Parse one spec into its operations and its provenance.

        G0.16-T1 (#1303): the synchronous parser is offloaded to a thread
        pool -- it is the worst event-loop-blocking offender on real vendor
        specs (vmware/9.0 ingest blocked the loop for ~30 s before this hop).
        """
        return await asyncio.to_thread(
            parse_openapi_with_provenance,
            spec.download_address,
            spec_source=spec.uri,
            content=spec.content,
            stored_uri=spec.uri,
        )

    async def _stamp_profiled_connector(
        self,
        *,
        product: str,
        version: str,
        impl_id: str,
        connector_id: str,
        tenant_id: UUID | None,
        execution_profile: ExecutionProfile,
        sessionmaker: async_sessionmaker[AsyncSession],
    ) -> LoginSetupOutcome:
        """Save the login type and stamp a profiled connector built from it.

        The non-catalog on-ramp (#2289) sibling of
        :func:`~meho_backplane.operations.ingest.boot_stamp.stamp_catalog_profiled_connectors`:
        synthesises a
        :class:`~meho_backplane.connectors.profiled.ProfiledRestConnector`
        subclass carrying the profile and registers it under the triple via
        the review-gate-preserving
        :meth:`ReviewService.record_ingested_login_setup` seam, in the table
        of the ingest's scope: a tenant's login setup applies only to that tenant's
        calls. Returns the
        :data:`~meho_backplane.operations.ingest.login_setup.LoginSetupOutcome`.
        A registered or replaced login setup writes a
        ``meho_connector_profile_stamp`` audit row under the ingesting
        operator; no stamp enables an op.

        The login type is saved, so the class can be built again
        after a restart or on another replica
        (:func:`~meho_backplane.operations.ingest.ingest_auth_store.restore_ingested_profiled_connectors`).
        The outcome compares against the saved login type, and the saved
        row and its audit row commit together before the class is used. A
        failed commit stops the ingest before anything is registered, so a
        retry saves, audits and stamps again.
        """
        review_service = ReviewService(self._operator, sessionmaker=sessionmaker)
        return await review_service.record_ingested_login_setup(
            connector_id, tenant_id=tenant_id, profile=execution_profile
        )

    async def _run_grouping_phase(
        self,
        *,
        product: str,
        version: str,
        impl_id: str,
        tenant_id: UUID | None,
        sessionmaker: async_sessionmaker[AsyncSession],
    ) -> GroupingResult:
        """Resolve the LLM client, run :func:`run_llm_grouping`, then mark the groups.

        After the grouping, each group's "attributes confirmed" mark is set
        again (:func:`~meho_backplane.operations.ingest.group_attributes.refresh_group_marks`):
        a group that got an operation with no stored attributes is not
        confirmed any more, and a group the pack's overlay names in full is
        confirmed by the pack. The operations with no group before the
        grouping are the ones that can join a group; a person's mark that
        this step clears or replaces gets one audit row that names them.
        """
        async with sessionmaker() as session:
            ungrouped = await load_unassigned_ops(
                session, product=product, version=version, impl_id=impl_id, tenant_id=tenant_id
            )
        joined_op_ids = {row.op_id for row in ungrouped}
        llm_client = self._llm_client_factory()
        result = await run_llm_grouping(
            llm_client=llm_client,
            operator_sub=self._operator.sub,
            operator_tenant_id=self._operator.tenant_id,
            product=product,
            version=version,
            impl_id=impl_id,
            tenant_id=tenant_id,
            batch_size=DEFAULT_GROUPING_BATCH_SIZE,
            min_groups=DEFAULT_MIN_GROUPS,
            max_groups=DEFAULT_MAX_GROUPS,
            sessionmaker=sessionmaker,
        )
        async with sessionmaker() as session:
            await refresh_group_marks(
                session,
                product=product,
                version=version,
                impl_id=impl_id,
                tenant_id=tenant_id,
                overlay_keys=attributes_overlay_for(
                    product,
                    rules_label(product=product, version=version, impl_id=impl_id),
                    impl_id=impl_id,
                ),
                joined_op_ids=joined_op_ids,
                connector_id=build_connector_id(product, version, impl_id),
                operator_sub=self._operator.sub,
                operator_tenant_id=self._operator.tenant_id,
                now=datetime.now(UTC),
            )
            await session.commit()
        return result
