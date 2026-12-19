# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group
# code-quality-allow: one domain of the ORM model package; the long column
# docstrings are the schema record, so the module stays whole.

"""The topology graph: nodes, node identities, edges, and their history,
plus the node-kind and edge-kind vocabularies.
"""

from __future__ import annotations

import re
import uuid
from datetime import UTC, datetime
from enum import StrEnum
from typing import Final

import sqlalchemy as sa
from sqlalchemy import (
    DateTime,
    ForeignKey,
    Index,
    Text,
    Uuid,
)
from sqlalchemy.orm import Mapped, mapped_column

from meho_backplane.db.models._base import _PORTABLE_BIG_SERIAL, _PORTABLE_JSON, Base, _ck_in

__all__ = [
    "KIND_SLUG_MAX_LENGTH",
    "KIND_SLUG_MIN_LENGTH",
    "KIND_SLUG_PATTERN",
    "KIND_SLUG_RE",
    "SOURCE_SCOPE_GLOBAL",
    "SOURCE_SCOPE_PATTERN",
    "WELL_KNOWN_NODE_KINDS",
    "GraphEdge",
    "GraphEdgeHistory",
    "GraphEdgeKind",
    "GraphHistoryChangeKind",
    "GraphNode",
    "GraphNodeHistory",
    "GraphNodeIdentity",
    "is_valid_kind_slug",
]

#: Slug grammar for :attr:`GraphNode.kind` / :attr:`GraphEdge.kind` --
#: the open-vocabulary contract Initiative #2533 (T1 #2534) replaces the
#: closed IN-list CHECKs with. Lowercase alphanumeric runs joined by
#: single ``.`` / ``_`` / ``-`` separators; no leading / trailing /
#: doubled separators. Full validation (pattern + length) lives in
#: Python at every write boundary (:mod:`meho_backplane.topology.nodes`,
#: :mod:`meho_backplane.topology.annotate`, the REST body models, the
#: MCP inputSchemas); the DB layer keeps only the portable minimal
#: shape CHECK below (length bounds + lowercase) because regex CHECKs
#: are not portable across PostgreSQL and the SQLite unit suite.
KIND_SLUG_PATTERN: Final[str] = r"^[a-z0-9]+(?:[._-][a-z0-9]+)*$"

#: Length bounds for a kind slug. Mirrored in migration ``0063``'s
#: shape CHECK and in every boundary schema (Pydantic
#: ``StringConstraints``, MCP ``minLength`` / ``maxLength``).
KIND_SLUG_MIN_LENGTH: Final[int] = 2
KIND_SLUG_MAX_LENGTH: Final[int] = 63

#: Compiled form of :data:`KIND_SLUG_PATTERN` for the Python-side
#: validators. Module-level so the write paths don't recompile per call.
KIND_SLUG_RE: Final[re.Pattern[str]] = re.compile(KIND_SLUG_PATTERN)


def is_valid_kind_slug(kind: str) -> bool:
    """Return ``True`` when *kind* satisfies the open-vocabulary slug grammar.

    The single Python-side source of truth for kind validation --
    :func:`meho_backplane.topology.nodes._validate_kind` and
    :func:`meho_backplane.topology.annotate._validate_kind` both call
    this, so the node and edge paths cannot drift. Checks the length
    bounds first (the regex has no length anchor) and then the slug
    pattern.
    """
    return (
        KIND_SLUG_MIN_LENGTH <= len(kind) <= KIND_SLUG_MAX_LENGTH
        and KIND_SLUG_RE.fullmatch(kind) is not None
    )


#: Well-known :attr:`GraphNode.kind` values -- the documented core set,
#: **not** an enforced vocabulary. Initiative #2533 (T1 #2534) opened
#: the kind space: any slug matching :data:`KIND_SLUG_PATTERN` is a
#: valid node kind, and this tuple survives as the convention layer --
#: docs tables, UI filter dropdowns, and error-message suggestions all
#: source from it. Prefer a well-known kind when one fits; a novel kind
#: (``dns-record``, ``database``, ``certificate``, ...) enters the
#: graph through a normal write. Same open-set-plus-documented-core
#: pattern as Backstage's well-known relations and ServiceNow's
#: extensible CI classes.
WELL_KNOWN_NODE_KINDS: tuple[str, ...] = (
    "target",
    "vm",
    "host",
    "network",
    "datastore",
    "namespace",
    "pod",
    "service",
    "ingress",
    "node",
    "principal",
    "vault-role",
    "vault-mount",
    "volume",
)


class GraphEdgeKind(StrEnum):
    """Well-known :attr:`GraphEdge.kind` values -- the documented core set.

    Initiative #364 (G9.2) originally locked the edge-kind vocabulary at
    these ten members so the (never-shipped) v0.2.next policy-engine
    grammar would stay portable across tenants. Initiative #2533 (T1
    #2534) reversed the lock: the kind space is **open** -- any slug
    matching :data:`KIND_SLUG_PATTERN` is a valid edge kind -- and this
    enum survives as the *well-known* set, the convention layer that
    feeds docs tables, UI suggestion lists (``datalist``), and
    error-message hints. Membership is no longer enforced anywhere;
    prefer a well-known kind when one fits, and use a novel slug
    (``resolves-to``, ``same-as``, ...) when none does. The ``same-as``
    curated-edge convention for cross-system identity stitching is
    documented in :file:`docs/architecture/topology.md`.

    The four auto-discoverable kinds (refresh service writes these on
    every probe-derived edge):

    * :attr:`RUNS_ON` -- ``vm`` ``runs-on`` ``host``, ``pod`` ``runs-on``
      ``node``: the physical / scheduling host of a workload.
    * :attr:`MOUNTS` -- ``vm`` ``mounts`` ``datastore``, ``pod`` ``mounts``
      ``volume``: storage attachment.
    * :attr:`ROUTES_THROUGH` -- ``ingress`` ``routes-through`` ``service``,
      ``service`` ``routes-through`` ``pod``: network routing path.
    * :attr:`BELONGS_TO` -- ``pod`` ``belongs-to`` ``namespace``, ``vm``
      ``belongs-to`` ``host`` (logical group membership).

    The six curated-only kinds (operator-asserted via
    ``meho topology annotate``; cannot be derived from probes):

    * :attr:`AUTHENTICATES_VIA` -- principal -> identity-provider node
      (e.g. ``k8s-sa-foo`` -> ``vault-role-bar``). The canonical
      cross-system example.
    * :attr:`DEPENDS_ON` -- cross-system functional dependency (e.g.
      ``service-X`` -> ``database-Y`` where neither side knows about the
      other in its own probe output).
    * :attr:`REPLICATES_TO` -- operator-asserted replication relationship
      between two storage / database nodes.
    * :attr:`BACKED_UP_BY` -- operator-asserted backup relationship.
    * :attr:`ROUTES_VIA` -- operator-asserted network path through an
      intermediary (e.g., ``vm-A`` -> ``firewall-X`` -> ``vm-B`` when the
      probes only see point-to-point reachability).
    * :attr:`POLICY_BINDS` -- RBAC / policy attachment that crosses
      connector boundaries (e.g., ``kubernetes-namespace-prod`` ->
      ``vault-policy-prod-read``).

    Unlike the closed-enum pattern :class:`AuthModel` follows, this
    enum is **not** paired with a membership CHECK constraint --
    migration ``0063`` replaced ``ck_graph_edge_kind``'s IN-list with
    the minimal slug-shape CHECK (length bounds + lowercase), and full
    slug validation lives Python-side via :func:`is_valid_kind_slug`.
    """

    RUNS_ON = "runs-on"
    MOUNTS = "mounts"
    ROUTES_THROUGH = "routes-through"
    BELONGS_TO = "belongs-to"
    AUTHENTICATES_VIA = "authenticates-via"
    DEPENDS_ON = "depends-on"
    REPLICATES_TO = "replicates-to"
    BACKED_UP_BY = "backed-up-by"
    ROUTES_VIA = "routes-via"
    POLICY_BINDS = "policy-binds"


#: Closed enum of :attr:`GraphNode.source` / :attr:`GraphEdge.source`
#: -- ``auto`` for probe-derived rows (T3 refresh), ``curated`` for
#: operator-asserted ones (G9.2 edges; #2536 node seeds via
#: :func:`meho_backplane.topology.nodes.create_or_get_node`). Shared
#: between ``ck_graph_node_source`` (migration ``0066``) and
#: ``ck_graph_edge_source`` (migration ``0007``) so the two halves of
#: the curated-durability discipline cannot drift.
_GRAPH_SOURCES: tuple[str, ...] = ("auto", "curated")


#: :attr:`GraphNode.source_scope` value for a node whose name means the
#: same thing for the whole tenant, whichever source reported it (#3739).
SOURCE_SCOPE_GLOBAL: Final[str] = "global"

#: The full :attr:`GraphNode.source_scope` grammar (#3739). Three forms:
#:
#: * ``global`` -- the name is tenant-wide (see :data:`SOURCE_SCOPE_GLOBAL`).
#: * ``target:<uuid>`` -- the name is only unique inside one target; the
#:   UUID is that target's ``targets.id``.
#: * ``legacy:<uuid>`` -- a pre-migration row kept apart from scoped rows;
#:   the UUID is the row's own ``graph_node.id``, so two legacy rows never
#:   collide.
#:
#: UUIDs are canonical lowercase text. ``NULL`` means "not resolved yet".
SOURCE_SCOPE_PATTERN: Final[str] = (
    r"^(?:global|(?:target|legacy):"
    r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})$"
)


def _ck_source_scope(column: str) -> str:
    """Render the portable CHECK body for :data:`SOURCE_SCOPE_PATTERN`.

    Regex CHECKs are not portable, so the UUID form is checked in four
    portable steps: the 7-character prefix (``=`` is case-sensitive on
    both dialects, unlike SQLite ``LIKE``); the ``LIKE`` layout (length
    and hyphen positions); exactly four hyphens (``_`` in ``LIKE`` also
    matches a hyphen); and ``ltrim`` with the lowercase hex alphabet
    (anything left over is a bad character). ``substr`` / ``replace`` /
    ``ltrim`` mean the same on PostgreSQL and SQLite. Mirrored verbatim
    in migration ``0108``.
    """
    return (
        f"{column} IS NULL "
        f"OR {column} = 'global' "
        f"OR (substr({column}, 1, 7) IN ('target:', 'legacy:') "
        f"AND {column} LIKE '_______________-____-____-____-____________' "
        f"AND length(replace({column}, '-', '')) = 39 "
        f"AND ltrim(substr({column}, 8), '0123456789abcdef-') = '')"
    )


def _ck_kind_shape(column: str) -> str:
    """Render the portable minimal shape CHECK for an open kind column.

    Length bounds plus a lowercase guard -- ``length()`` and ``lower()``
    are portable across PostgreSQL 16 and SQLite, while regex CHECKs
    are not (PG's ``~`` operator has no SQLite equivalent). The full
    slug grammar (:data:`KIND_SLUG_PATTERN`) is enforced Python-side
    at every write boundary; this CHECK is the DB-layer backstop that
    keeps out-of-band inserts from landing obviously-malformed kinds.
    Mirrored verbatim in migration ``0063``.
    """
    return (
        f"length({column}) >= {KIND_SLUG_MIN_LENGTH} "
        f"AND length({column}) <= {KIND_SLUG_MAX_LENGTH} "
        f"AND {column} = lower({column})"
    )


class GraphNode(Base):
    """A node in the per-tenant topology graph.

    Initiative #363 (G9.1) substrate, Task #448 (T1). Each row models
    one object an agent may need to reason about: a registered target,
    a VM, a host, a network, a datastore, a namespace, a pod, a
    service, an ingress, a node, a principal, a vault mount, a vault
    role, a volume -- or any other resource class a connector or
    operator needs to represent: ``kind`` is an open slug-validated
    vocabulary (T1 #2534), with :data:`WELL_KNOWN_NODE_KINDS` as the
    documented core set.

    Schema decisions for :class:`GraphNode`:

    * ``id`` -- UUID primary key. Same portable :class:`Uuid` shape the
      rest of the model graph uses; PG production gets a
      ``gen_random_uuid()`` server default via migration ``0007``, the
      ORM falls back to ``default=uuid.uuid4`` on SQLite and for
      out-of-band inserts.
    * ``tenant_id`` -- UUID NOT NULL with a real
      ``REFERENCES tenant(id)`` FK. Unlike :attr:`AuditLog.tenant_id`
      (chassis-era rows with no real tenant to point at; FK deferred
      to v0.2.next backfill), :class:`GraphNode` is a brand-new
      substrate with no pre-existing rows. Enforcing the FK at the DB
      layer is the cheapest point to make the ownership invariant
      unbreakable: T3's refresh service cannot silently insert orphan
      rows for a typo'd / deleted / replayed tenant id. No
      ``ondelete`` clause -- tenant deletion is a major operation
      that must clear the tenant's graph first; the default
      ``NO ACTION`` blocks the cascade.
    * ``kind`` -- Text NOT NULL with a DB-layer minimal shape CHECK
      (length 2--63, lowercase; migration ``0063``). The vocabulary is
      open: full slug validation (:data:`KIND_SLUG_PATTERN`) runs
      Python-side at every write boundary, and
      :data:`WELL_KNOWN_NODE_KINDS` documents the core set.
    * ``name`` -- Text NOT NULL. Human-readable handle within the
      tenant + kind axis. Uniqueness is enforced by the named
      ``graph_node_tenant_kind_name_idx`` (unique b-tree on
      ``(tenant_id, kind, name)``).
    * ``target_id`` -- UUID NULL with a real
      ``REFERENCES targets(id) ON DELETE SET NULL`` FK. NULL when the
      node is not itself a registered target (an inner-graph VM, pod,
      datastore). ``SET NULL`` because removing a target should not
      cascade-delete the topology data the agent may still want to
      reason about; the node lives on as a non-target row.
    * ``source`` -- Text NOT NULL DEFAULT ``'auto'`` with a DB-layer
      ``CHECK source IN (...)`` constraint (migration ``0066``;
      mirrors :attr:`GraphEdge.source` / ``ck_graph_edge_source``).
      ``auto`` for probe-derived rows (T3 refresh); ``curated`` for
      operator/agent-seeded rows
      (:func:`meho_backplane.topology.nodes.create_or_get_node`).
      The refresh service keys its curated-node durability discipline
      on this column (#2536): a probe re-observation of a curated
      node bumps ``last_seen`` only -- no property overwrite, no
      ``target_id`` adoption -- and no refresh ever soft-deletes a
      curated node.
    * ``properties`` -- portable JSON -> JSONB NOT NULL DEFAULT
      ``{}``. Per-node structured data the connector populates at
      discover time (e.g. a VM's power state, a pod's status phase);
      the column is the forward-compat escape hatch for shape
      evolution without DDL changes.
    * ``discovered_by`` -- Text NOT NULL. Connector product slug
      (``vmware``, ``kubernetes``, ``vault``, ...) when probe-derived,
      or the operator's JWT ``sub`` for manually-seeded rows (G9.2).
      No CHECK constraint -- the value space is open-ended as new
      connectors land.
    * ``first_seen`` -- ``timestamptz`` NOT NULL. PG-side ``now()``
      server default via the migration; the ORM also declares
      ``default=lambda: datetime.now(UTC)`` for SQLite dev/test.
    * ``last_seen`` -- ``timestamptz`` NULL. Refresh writes a
      timestamp on every observation; the refresh service nulls it
      out once a node has been absent past the configured threshold
      (the spec's soft-delete signal -- the row stays queryable for
      G9.3 history replay but is filtered out of default queries).
    * ``source_scope`` -- Text NULL with the portable
      ``ck_graph_node_source_scope`` CHECK (migration ``0108``,
      #3739). Says where the node's name is unique: ``global``,
      ``target:<uuid>`` or ``legacy:<uuid>`` (see
      :data:`SOURCE_SCOPE_PATTERN`). ``NULL`` means not resolved yet:
      the row predates source-qualified identity, and ``target_id``
      only names the last target that saw it, so readers must not
      treat it as the scope. Writers fill it only after the staged
      scope cut-over (#3749, :mod:`meho_backplane.topology.scope_repair`),
      which also makes it ``NOT NULL`` at the database level. This
      declaration keeps the pre-cut-over shape that fresh installs have.
    * ``source_scope_provenance`` -- Text NULL. What set
      ``source_scope`` (``migration:0108`` for the backfill). Lets the
      later repair tell a mechanical value from a rediscovered one.

    Indexes on :class:`GraphNode`:

    * ``graph_node_tenant_kind_name_idx`` -- unique b-tree on
      ``(tenant_id, kind, name)``. Enforces the "one (kind, name) per
      tenant" invariant at the DB layer. Named index only; no
      ``unique=True`` on the column triple to avoid PG auto-generating
      a duplicate anonymous index alongside it. It stays in place until
      the staged cut-over: PostgreSQL treats NULLs as distinct in a
      unique index, so adding ``source_scope`` as a fourth key column
      would let two unresolved rows share a name. The cut-over (#3749)
      drops it and makes ``graph_node_tenant_scope_kind_name_idx``
      unique instead.
    * ``graph_node_tenant_scope_kind_name_idx`` -- non-unique b-tree on
      ``(tenant_id, source_scope, kind, name)`` (migration ``0108``).
      Serves per-scope lookups and the "unresolved rows" scan.

    The model deliberately ships with no helper methods -- write paths
    land in T3's refresh service, read paths in T4's recursive-CTE
    traversal helpers and the API/CLI/MCP fronts in T5--T7.
    """

    __tablename__ = "graph_node"

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(),
        primary_key=True,
        default=uuid.uuid4,
    )
    tenant_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(),
        ForeignKey("tenant.id"),
        nullable=False,
    )
    kind: Mapped[str] = mapped_column(Text, nullable=False)
    name: Mapped[str] = mapped_column(Text, nullable=False)
    target_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(),
        ForeignKey("targets.id", ondelete="SET NULL"),
        nullable=True,
        default=None,
    )
    source: Mapped[str] = mapped_column(Text, nullable=False, default="auto")
    properties: Mapped[dict[str, object]] = mapped_column(
        _PORTABLE_JSON,
        nullable=False,
        default=dict,
    )
    discovered_by: Mapped[str] = mapped_column(Text, nullable=False)
    first_seen: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(UTC),
    )
    last_seen: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
        default=None,
    )
    source_scope: Mapped[str | None] = mapped_column(Text, nullable=True, default=None)
    source_scope_provenance: Mapped[str | None] = mapped_column(
        Text,
        nullable=True,
        default=None,
    )

    __table_args__ = (
        Index(
            "graph_node_tenant_kind_name_idx",
            "tenant_id",
            "kind",
            "name",
            unique=True,
            postgresql_using="btree",
        ),
        Index(
            "graph_node_tenant_scope_kind_name_idx",
            "tenant_id",
            "source_scope",
            "kind",
            "name",
            postgresql_using="btree",
        ),
        sa.CheckConstraint(
            _ck_kind_shape("kind"),
            name="ck_graph_node_kind",
        ),
        sa.CheckConstraint(
            _ck_in("source", _GRAPH_SOURCES),
            name="ck_graph_node_source",
        ),
        sa.CheckConstraint(
            _ck_source_scope("source_scope"),
            name="ck_graph_node_source_scope",
        ),
    )


class GraphNodeIdentity(Base):
    """Canonical identity key indexed on a :class:`GraphNode`.

    Enables O(1) lookup by IP, MAC, FQDN, BIOS/hardware UUID, serial, or
    provider/MOID across targets and connectors, driving both deterministic
    cross-layer stitching (e.g. nested VCF ESXi VM <-> inner vCenter HostSystem
    <-> NSX HostNode) and agent ``query_topology(kind="search")`` queries.
    """

    __tablename__ = "graph_node_identity"

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(),
        primary_key=True,
        default=uuid.uuid4,
    )
    tenant_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(),
        ForeignKey("tenant.id"),
        nullable=False,
    )
    node_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(),
        ForeignKey("graph_node.id", ondelete="CASCADE"),
        nullable=False,
    )
    key_type: Mapped[str] = mapped_column(Text, nullable=False)
    key_value: Mapped[str] = mapped_column(Text, nullable=False)
    last_seen: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(UTC),
    )

    __table_args__ = (
        Index(
            "graph_node_identity_unique_idx",
            "tenant_id",
            "node_id",
            "key_type",
            "key_value",
            unique=True,
            postgresql_using="btree",
        ),
        Index(
            "graph_node_identity_lookup_idx",
            "tenant_id",
            "key_type",
            "key_value",
            postgresql_using="btree",
        ),
        Index(
            "graph_node_identity_node_idx",
            "tenant_id",
            "node_id",
            postgresql_using="btree",
        ),
        sa.CheckConstraint(
            _ck_kind_shape("key_type"),
            name="ck_graph_node_identity_key_type",
        ),
        sa.CheckConstraint(
            "length(key_value) BETWEEN 1 AND 255",
            name="ck_graph_node_identity_key_value",
        ),
    )


class GraphEdge(Base):
    """A directed edge between two :class:`GraphNode` rows.

    Initiative #363 (G9.1) substrate, Task #448 (T1). Adjacency-list
    shape -- ``from_node_id`` and ``to_node_id`` are explicit columns
    -- so PG 16's ``WITH RECURSIVE ... CYCLE`` clause (§7.8.2.2 of
    the PG manual) can walk dependents (reverse) and dependencies
    (forward) without a graph extension.

    Schema decisions for :class:`GraphEdge`:

    * ``id`` -- UUID primary key. Same portable :class:`Uuid` shape.
    * ``tenant_id`` -- UUID NOT NULL with a real
      ``REFERENCES tenant(id)`` FK. Same rationale as
      :attr:`GraphNode.tenant_id`.
    * ``from_node_id`` / ``to_node_id`` -- UUID NOT NULL with real
      ``REFERENCES graph_node(id) ON DELETE CASCADE`` FKs.
      Hard-deleting a node hard-deletes its edges; refresh-driven
      soft-deletes (``GraphNode.last_seen=NULL``) leave the edges
      alone, so the cascade is invisible during normal operation and
      exists only for tenant purges + test cleanup.
    * ``kind`` -- Text NOT NULL with a DB-layer minimal shape CHECK
      (length 2--63, lowercase; migration ``0063``). The vocabulary is
      open: full slug validation (:data:`KIND_SLUG_PATTERN`) runs
      Python-side at every write boundary, and :class:`GraphEdgeKind`
      documents the well-known core set (four auto-discoverable kinds
      the refresh service writes plus six curated cross-system kinds).
    * ``source`` -- Text NOT NULL with a DB-layer
      ``CHECK source IN (...)`` constraint. ``auto`` for
      probe-derived (T3 refresh); ``curated`` for the
      operator-asserted edges G9.2 (#364) ships.
    * ``properties`` -- portable JSON -> JSONB NOT NULL DEFAULT
      ``{}``. Per-edge structured data (e.g. a mount's options, a
      route's port). Same forward-compat escape-hatch shape as
      :attr:`GraphNode.properties`.
    * ``discovered_by`` -- Text NOT NULL. Connector slug or
      ``curated``; same shape as :attr:`GraphNode.discovered_by`.
    * ``first_seen`` -- ``timestamptz`` NOT NULL. PG-side ``now()``
      server default; ORM falls back to
      ``default=lambda: datetime.now(UTC)`` on SQLite.
    * ``last_seen`` -- ``timestamptz`` NULL. Same soft-delete
      semantics as :attr:`GraphNode.last_seen` -- refresh writes a
      timestamp on observation, NULL signals soft-delete.

    Indexes on :class:`GraphEdge`:

    * ``graph_edge_tenant_endpoints_kind_idx`` -- unique b-tree on
      ``(tenant_id, from_node_id, to_node_id, kind)``. At most one
      edge of a given ``kind`` between a pair of nodes within a
      tenant.
    * ``graph_edge_tenant_from_idx`` -- b-tree on
      ``(tenant_id, from_node_id)``. Drives the *dependencies*
      (forward) recursive-CTE traversal in T4.
    * ``graph_edge_tenant_to_idx`` -- b-tree on
      ``(tenant_id, to_node_id)``. Drives the *dependents* (reverse)
      recursive-CTE traversal in T4.

    The model deliberately ships with no helper methods -- read /
    write paths live in the refresh service (T3) and the
    recursive-CTE traversal module (T4).
    """

    __tablename__ = "graph_edge"

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(),
        primary_key=True,
        default=uuid.uuid4,
    )
    tenant_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(),
        ForeignKey("tenant.id"),
        nullable=False,
    )
    from_node_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(),
        ForeignKey("graph_node.id", ondelete="CASCADE"),
        nullable=False,
    )
    to_node_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(),
        ForeignKey("graph_node.id", ondelete="CASCADE"),
        nullable=False,
    )
    kind: Mapped[str] = mapped_column(Text, nullable=False)
    source: Mapped[str] = mapped_column(Text, nullable=False)
    properties: Mapped[dict[str, object]] = mapped_column(
        _PORTABLE_JSON,
        nullable=False,
        default=dict,
    )
    discovered_by: Mapped[str] = mapped_column(Text, nullable=False)
    first_seen: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(UTC),
    )
    last_seen: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
        default=None,
    )

    __table_args__ = (
        Index(
            "graph_edge_tenant_endpoints_kind_idx",
            "tenant_id",
            "from_node_id",
            "to_node_id",
            "kind",
            unique=True,
            postgresql_using="btree",
        ),
        Index(
            "graph_edge_tenant_from_idx",
            "tenant_id",
            "from_node_id",
            postgresql_using="btree",
        ),
        Index(
            "graph_edge_tenant_to_idx",
            "tenant_id",
            "to_node_id",
            postgresql_using="btree",
        ),
        sa.CheckConstraint(
            _ck_kind_shape("kind"),
            name="ck_graph_edge_kind",
        ),
        sa.CheckConstraint(
            _ck_in("source", _GRAPH_SOURCES),
            name="ck_graph_edge_source",
        ),
    )


class GraphHistoryChangeKind(StrEnum):
    """Closed enum of :attr:`GraphNodeHistory.change_kind` /
    :attr:`GraphEdgeHistory.change_kind` values.

    Initiative #365 (G9.3) locks the temporal-change vocabulary at three
    members -- one per discoverable mutation shape against the live
    :class:`GraphNode` / :class:`GraphEdge` tables. The diff-on-write
    hook (T2 #857) chooses one of these three values per history-row
    emission; the closed enum + DB-layer ``CHECK`` constraint move in
    lock-step via migration ``0012``, mirroring the discipline
    :class:`GraphEdgeKind` follows (migration ``0010``).

    The vocabulary is intentionally **not** the union of every possible
    mutation -- a noisy ``soft_deleted`` / ``rediscovered`` /
    ``last_seen_advanced`` split would push the diff-on-write hook
    toward expressing field-level deltas in the row shape, when the
    structured ``snapshot`` JSONB already carries that information.
    Three coarse change kinds keep the history row shape stable across
    refresh / annotate / unannotate paths.

    Members:

    * :attr:`CREATED` -- the row did not exist before this mutation;
      ``snapshot.before`` is NULL-shaped, ``snapshot.after`` carries the
      full post-insert row JSON.
    * :attr:`UPDATED` -- the row existed and one or more columns
      changed in place; ``snapshot.before`` carries the pre-mutation
      row JSON, ``snapshot.after`` the post-mutation row JSON.
    * :attr:`REMOVED` -- the row was hard-deleted or soft-deleted
      (``last_seen`` reset to NULL by the refresh service);
      ``snapshot.before`` carries the final row JSON, ``snapshot.after``
      is NULL-shaped. Drives the partial tombstone-replay index on
      both history tables.
    """

    CREATED = "created"
    UPDATED = "updated"
    REMOVED = "removed"


#: Closed enum of ``change_kind`` values used by both history tables.
#: Derived from :class:`GraphHistoryChangeKind` so the enum and the
#: DB-layer ``CHECK`` constraint cannot drift; the drift guard at
#: :mod:`tests.test_topology_history_migration` enforces the equality
#: at unit-test time. (The graph ``kind`` columns dropped this
#: derived-tuple pattern when T1 #2534 opened their vocabularies;
#: ``change_kind`` remains a genuinely closed enum.)
_GRAPH_HISTORY_CHANGE_KINDS: tuple[str, ...] = tuple(k.value for k in GraphHistoryChangeKind)


class GraphNodeHistory(Base):
    """An append-only history row for one :class:`GraphNode` mutation.

    Initiative #365 (G9.3) substrate, Task #856 (T1). Mirrors the
    :class:`AuditLog` append-only recipe (one row per
    discovery-driven mutation, indexed by tenant + time, JSONB
    snapshot) and is the storage half of the diff-on-write hook T2
    (#857) lands. T1 ships only the table + the ORM model; no write
    path exists yet.

    Append-only semantics: the application never issues an UPDATE or
    DELETE against this table. ``removed`` rows are tombstones, not
    deletions -- the row stays for the operator-visible "when was
    this node removed?" query. Retention is bounded by the prune
    task T6 (#858) at ``TOPOLOGY_HISTORY_RETENTION_DAYS`` (default
    90); rows older than the retention window are dropped in one
    audited batch per run.

    Schema decisions for :class:`GraphNodeHistory`:

    * ``history_id`` -- ``BIGSERIAL`` on PG, autoincrementing
      ``INTEGER`` on SQLite. Insert-ordered, monotonic, cheap. The
      append-only shape makes a 64-bit counter the right primary key
      -- UUIDs would force the diff-on-write hook to either generate
      one Python-side (extra entropy on a write-heavy path) or read
      back the server-default (extra round-trip). See migration
      ``0012`` docstring for the dialect-portability rationale.
    * ``node_id`` -- ``UUID`` with a real
      ``REFERENCES graph_node(id) ON DELETE SET NULL`` FK. Nullable in
      the ORM signature so the SET NULL transition compiles; the diff-
      on-write hook always populates it. ``SET NULL`` rather than
      ``CASCADE`` is the load-bearing decision: history rows must
      survive the deletion of the live node they reference. A hard
      cascade would drop the entire history of a removed node -- the
      data G9.3 exists to preserve.
    * ``tenant_id`` -- ``UUID`` NOT NULL with a real
      ``REFERENCES tenant(id)`` FK. Same brand-new-substrate rationale
      as :class:`GraphNode` / :class:`GraphEdge` / :class:`Document` /
      :class:`BroadcastOverride`.
    * ``change_kind`` -- ``TEXT`` NOT NULL with a DB-layer
      ``CHECK change_kind IN ('created', 'updated', 'removed')``
      constraint. Mirrored in :class:`GraphHistoryChangeKind`.
    * ``snapshot`` -- portable JSON -> JSONB NOT NULL DEFAULT ``{}``.
      ``{before, after}`` projection; semantics per change-kind member
      docstrings on :class:`GraphHistoryChangeKind`.
    * ``audit_id`` -- ``UUID`` nullable. Soft-FK to
      :class:`AuditLog.id` -- the request whose contextvar carried
      the operation that caused this mutation. Same soft-FK discipline
      as :attr:`AuditLog.tenant_id` / :attr:`AuditLog.target_id` /
      :attr:`AuditLog.parent_audit_id` -- see migration ``0012``
      docstring for the retention-coupling rationale.
    * ``valid_from`` -- ``timestamptz`` NOT NULL. PG-side ``now()``
      server default; the ORM also declares
      ``default=lambda: datetime.now(UTC)`` for SQLite dev/test.

    Indexes on :class:`GraphNodeHistory`:

    * ``graph_node_history_tenant_node_valid_from_idx`` -- composite
      b-tree on ``(tenant_id, node_id, valid_from DESC)``. Drives the
      per-resource history walk (T3 ``meho topology history``).
    * ``graph_node_history_tenant_valid_from_idx`` -- composite b-tree
      on ``(tenant_id, valid_from DESC)``. Drives the tenant-wide
      timeline scan (T5 ``meho topology timeline``).
    * ``graph_node_history_tenant_removed_idx`` -- **partial** b-tree
      on ``(tenant_id, valid_from DESC) WHERE change_kind = 'removed'``.
      Drives the tombstone-replay query. The partial keeps only the
      tombstone rows (typically << 5% of table volume on a healthy
      refresh cadence) so the query is a single indexed scan rather
      than a full timeline scan + post-filter.

    The model deliberately ships with no helper methods -- write paths
    land in T2's diff-on-write hook, read paths in T3 / T4 / T5's
    temporal-query verbs. Indexes are declared at the **migration**
    level (with DESC ordering on ``valid_from``) rather than via
    ``__table_args__`` because ``Index(... sa.text("col DESC") ...)``
    does not round-trip through Alembic's autogenerate detection; the
    migration is the single source of truth.
    """

    __tablename__ = "graph_node_history"

    history_id: Mapped[int] = mapped_column(
        _PORTABLE_BIG_SERIAL,
        primary_key=True,
        autoincrement=True,
        nullable=False,
    )
    # Nullable so the ON DELETE SET NULL transition compiles. The
    # diff-on-write hook in T2 always populates it on insert; the NULL
    # state only appears after the referenced node is hard-deleted.
    node_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(),
        ForeignKey("graph_node.id", ondelete="SET NULL"),
        nullable=True,
    )
    tenant_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(),
        ForeignKey("tenant.id"),
        nullable=False,
    )
    change_kind: Mapped[str] = mapped_column(Text, nullable=False)
    snapshot: Mapped[dict[str, object]] = mapped_column(
        _PORTABLE_JSON,
        nullable=False,
        default=dict,
    )
    # Soft-FK to audit_log.id -- see class / migration 0012 docstring.
    audit_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(),
        nullable=True,
        default=None,
    )
    valid_from: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(UTC),
    )

    # CHECK constraint mirrors :class:`GraphHistoryChangeKind`. Indexes
    # are declared at the migration layer (not here) because their DESC
    # ordering on ``valid_from`` does not round-trip through Alembic's
    # autogenerate path; the migration is the single source of truth
    # for index DDL.
    __table_args__ = (
        sa.CheckConstraint(
            _ck_in("change_kind", _GRAPH_HISTORY_CHANGE_KINDS),
            name="ck_graph_node_history_change_kind",
        ),
    )


class GraphEdgeHistory(Base):
    """An append-only history row for one :class:`GraphEdge` mutation.

    Initiative #365 (G9.3) substrate, Task #856 (T1). Mirror of
    :class:`GraphNodeHistory` for the edge side of the topology graph;
    every refresh-driven or operator-annotated edge mutation produces
    one row in this table inside the same transaction as the live-row
    mutation (T2 #857).

    Schema decisions match :class:`GraphNodeHistory` exactly, with one
    column substitution: ``node_id`` becomes ``edge_id`` and points at
    :class:`GraphEdge.id` instead of :class:`GraphNode.id`. The
    ``ON DELETE SET NULL`` semantics, soft-FK to :class:`AuditLog.id`,
    closed-enum ``change_kind`` CHECK constraint, JSONB snapshot, and
    ``valid_from`` server defaults are all identical -- the two history
    tables are symmetric by design so the temporal-query verbs
    (T3 / T4 / T5) can compose against both with one query shape.

    Indexes on :class:`GraphEdgeHistory`:

    * ``graph_edge_history_tenant_edge_valid_from_idx`` -- composite
      b-tree on ``(tenant_id, edge_id, valid_from DESC)``. Drives the
      per-resource history walk for an edge (T3
      ``meho topology history --include-edges``).
    * ``graph_edge_history_tenant_valid_from_idx`` -- composite b-tree
      on ``(tenant_id, valid_from DESC)``. Drives the tenant-wide
      timeline scan (T5).
    * ``graph_edge_history_tenant_removed_idx`` -- **partial** b-tree
      on ``(tenant_id, valid_from DESC) WHERE change_kind = 'removed'``.
      Drives the edge-side tombstone-replay query.

    Same migration-layer-owned-DDL discipline as
    :class:`GraphNodeHistory`: indexes are declared in migration
    ``0012`` with explicit DESC ordering on ``valid_from``, not via
    ``__table_args__``.
    """

    __tablename__ = "graph_edge_history"

    history_id: Mapped[int] = mapped_column(
        _PORTABLE_BIG_SERIAL,
        primary_key=True,
        autoincrement=True,
        nullable=False,
    )
    # Nullable so the ON DELETE SET NULL transition compiles -- same
    # rationale as :attr:`GraphNodeHistory.node_id`.
    edge_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(),
        ForeignKey("graph_edge.id", ondelete="SET NULL"),
        nullable=True,
    )
    tenant_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(),
        ForeignKey("tenant.id"),
        nullable=False,
    )
    change_kind: Mapped[str] = mapped_column(Text, nullable=False)
    snapshot: Mapped[dict[str, object]] = mapped_column(
        _PORTABLE_JSON,
        nullable=False,
        default=dict,
    )
    audit_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(),
        nullable=True,
        default=None,
    )
    valid_from: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(UTC),
    )

    __table_args__ = (
        sa.CheckConstraint(
            _ck_in("change_kind", _GRAPH_HISTORY_CHANGE_KINDS),
            name="ck_graph_edge_history_change_kind",
        ),
    )
