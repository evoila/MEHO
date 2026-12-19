# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group
# code-quality-allow: one domain of the ORM model package; the long column
# docstrings are the schema record, so the module stays whole.

"""The ``tenant`` and ``targets`` tables.

Schema decisions for :class:`Tenant`:

* ``id`` — UUID primary key. Same portable :class:`Uuid` shape the
  audit-log uses; PG production gets a ``gen_random_uuid()``
  server-default via the migration, the ORM falls back to
  ``default=uuid.uuid4`` for the SQLite dev/test driver and for
  out-of-band inserts.
* ``slug`` — Text NOT NULL UNIQUE. The operator-facing identifier
  (``tenant-a``, ``customer-a``); used in URLs, log lines,
  audit displays. Uniqueness is enforced **exclusively** by the
  named ``tenant_slug_idx`` b-tree index (declared
  ``unique=True``); the column itself omits ``unique=True`` so
  PostgreSQL does not auto-create a duplicate unique index next
  to the named one. The named index gives later migrations a
  stable identifier to reference.
* ``name`` — Text NOT NULL. Free-form display label
  (e.g. "Tenant A"); not constrained or indexed.
* ``created_at`` — ``timestamptz``. PG-side ``now()`` server
  default via the migration; the ORM also declares
  ``default=lambda: datetime.now(UTC)`` so SQLite dev/test paths
  populate the column without relying on the dialect.

Schema decisions for :class:`Target`:

* ``id`` — UUID primary key. Same portable :class:`Uuid` shape.
* ``tenant_id`` — UUID NOT NULL. Every target belongs to exactly one
  tenant. No FK clause in v0.2 (same soft-FK discipline as
  ``audit_log.tenant_id``); the G0.3 CRUD layer enforces referential
  integrity at the application layer until a tightening migration
  adds the FK.
* ``name`` — Text NOT NULL. Human-readable handle within the tenant.
  Uniqueness enforced by the named ``targets_tenant_name_idx``
  (partial unique b-tree on ``(tenant_id, name)``
  ``WHERE deleted_at IS NULL`` — live rows only, so a soft-deleted
  tombstone frees the name for re-use; migration ``0072`` / #2874).
* ``aliases`` — JSON/TEXT[], nullable. Secondary names for the target
  (DNS aliases, legacy hostnames). Stored as native ``TEXT[]`` on
  PostgreSQL (GIN-indexed for containment queries) and as a JSON
  array on SQLite (no native ARRAY type; GIN index skipped there).
  Portable via ``JSON().with_variant(PG_ARRAY(Text), "postgresql")``.
* ``product`` — Text NOT NULL. Product family identifier
  (e.g. ``kubernetes``, ``ssh``). Indexed with ``tenant_id`` via
  ``targets_tenant_product_idx`` for "list targets by product"
  queries.
* ``host`` — Text NOT NULL. Connection hostname or IP address.
* ``port`` — Integer, nullable. Defaults to the product's standard
  port at the connection layer; NULL means "use default".
* ``fqdn`` — Text, nullable. Fully-qualified domain name when it
  differs from ``host`` (e.g. service mesh names).
* ``secret_ref`` — Text, nullable. Vault path for credentials
  (populated by the G0.3 credential-binding layer, not T1).
* ``auth_model`` — Text NOT NULL DEFAULT ``'shared_service_account'``.
  How the agent authenticates to this target. Extensible via string
  values; the default covers the v0.2 SSA pattern.
* ``vpn_required`` — Boolean NOT NULL DEFAULT ``false``. Whether the
  agent must establish a VPN tunnel before connecting.
* ``verify_tls`` — Boolean NOT NULL DEFAULT ``true``. Whether connector
  dispatch verifies the target's TLS certificate chain. Default-secure;
  setting it ``false`` is the audited per-target opt-out for
  self-signed / internal-CA appliances (the dispatch wiring that
  consumes it lands in #1781). Added by migration ``0044`` with
  ``server_default=true`` so pre-#1780 rows backfill to the secure
  state.
* ``tls_ca_pin`` — Text, nullable. Per-target CA-trust pin: a PEM
  string carrying the CA / cert the connector must trust for this
  target while keeping ``CERT_REQUIRED`` + hostname verification ON
  (``ssl.SSLContext.load_verify_locations(cadata=...)``, the secure
  govc-thumbprint pattern). ``NULL`` (the default) means "no pin".
  The secure supersession of ``verify_tls=false`` and mutually
  exclusive with it (enforced at the API layer). Added by migration
  ``0045``; nullable, so the add-column is safe on a populated table
  with no backfill. The dispatch path that consumes it lands in #1784.
* ``tls_server_name`` — Text, nullable. Per-target TLS SNI /
  certificate-verification hostname, decoupled from ``host`` (the TCP
  connect address + wire ``Host:`` header). ``NULL`` (the default)
  means "derive the SNI / verify name from ``host`` as today". When
  set, dispatch keeps ``base_url=https://<host>`` (connect + ``Host`` =
  IP) and threads ``extensions={"sni_hostname": <name>}`` so the cert
  is verified against the override name -- letting an operator keep
  ``verify_tls=true`` + a cert-CN-pinned FQDN while sending
  ``Host: <IP>`` (the config a cert-CN-pinning appliance accepts).
  Orthogonal to ``verify_tls`` / ``tls_ca_pin`` (no mutual exclusion).
  Added by migration ``0050``; nullable, so the add-column is safe on a
  populated table. The dispatch path that consumes it lands in #2002.
* ``extras`` — JSON NOT NULL DEFAULT ``{}``. JSONB on PostgreSQL
  (binary, GIN-friendly), generic JSON on SQLite. Escape hatch for
  per-product structured data without DDL changes.
* ``notes`` — Text, nullable. Free-form operator notes.
* ``fingerprint`` — JSON nullable. Cached
  :class:`~meho_backplane.connectors.schemas.FingerprintResult` from
  the last successful probe (vendor / product / version / build /
  reachable / probed_at / probe_method / extras). ``NULL`` until first
  probe; populated by the probe route via
  :meth:`~meho_backplane.connectors.base.Connector.fingerprint`. The
  G0.6 resolver reads this column to pick a connector implementation
  without re-probing the live target. Added by migration ``0009``.
* ``preferred_impl_id`` — Text nullable. Operator override for the
  G0.6 resolver's tie-break ladder (#393): when multiple connector
  impls advertise overlapping ``(product, version)`` ranges, the
  resolver consults this column first and falls back to
  :attr:`~meho_backplane.connectors.base.Connector.priority` only when
  ``preferred_impl_id`` is ``NULL``. Plain text in v0.2 — same soft-FK
  discipline as ``product`` (matched against the in-process connector
  registry). Added by migration ``0009``.
* ``created_at`` / ``updated_at`` — ``timestamptz`` NOT NULL.
  PG-side ``now()`` server default via the migration; the ORM also
  declares ``default=lambda: datetime.now(UTC)`` for SQLite dev/test.
  The CRUD layer is responsible for updating ``updated_at`` on every
  write; no trigger is installed in v0.2 (added by convention in the
  application layer).

Indexes on :class:`Target`:

* ``targets_tenant_name_idx`` — partial unique b-tree on
  ``(tenant_id, name)`` ``WHERE deleted_at IS NULL`` — enforces the
  one-*live*-name-per-tenant invariant. Soft-deleted tombstones are
  excluded so a deleted name can be re-registered (migration ``0072``,
  #2874); a live duplicate still collides.
* ``targets_tenant_product_idx`` — b-tree on ``(tenant_id, product)``
  — drives the "list targets by product in tenant" query.
* ``targets_aliases_gin_idx`` — GIN on ``aliases`` (PostgreSQL only).
  Enables ``@>`` / ``&&`` array-containment queries for alias lookups.
  Declared on the model; the migration skips it on non-PG dialects.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime

import sqlalchemy as sa
from sqlalchemy import (
    DateTime,
    Index,
    Integer,
    Text,
    Uuid,
)
from sqlalchemy.orm import Mapped, mapped_column

from meho_backplane.db.models._base import _PORTABLE_ARRAY, _PORTABLE_JSON, Base

__all__ = ["Target", "Tenant"]


class Tenant(Base):
    """A tenant of the meho backplane.

    Every authenticated request post-G0.1 carries a ``tenant_id``
    JWT claim that resolves to a row in this table. The slug
    (``tenant-a``, ``customer-a``) is the operator-facing
    handle; the ``id`` is the FK keystone every per-tenant feature
    (knowledge bases, memory scopes, target registries, broadcast
    streams, audit-log scoping) joins on.

    The model deliberately ships with no helper methods — tenant
    rows are write-mostly (created via the future tenants-CRUD UX
    or seeding migration) and the query patterns are simple enough
    to live at the call site.
    """

    __tablename__ = "tenant"

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(),
        primary_key=True,
        default=uuid.uuid4,
    )
    # Uniqueness is enforced exclusively by the named ``tenant_slug_idx``
    # below (declared ``unique=True``). Setting ``unique=True`` on the
    # column too would prompt PostgreSQL to auto-create a second unique
    # index alongside the named one — two structurally identical b-tree
    # indexes maintained on every insert/update of ``tenant`` for zero
    # benefit. One named unique b-tree is enough; later migrations and
    # operators reference it by stable name.
    slug: Mapped[str] = mapped_column(
        Text,
        nullable=False,
    )
    name: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(UTC),
    )
    # Opt-in per-tenant policy flag for the #3133 dispatch-time announce
    # gate. Boolean NOT NULL DEFAULT ``false`` -- OFF by default. When
    # ``True`` the dispatcher rejects a caution-or-higher write-class op
    # that lacks an active announce claim (read through the cache-aware,
    # fail-open resolver in
    # :mod:`meho_backplane.broadcast.announce_gate`). A first-class typed
    # column -- the structured per-tenant policy store the boolean belongs
    # in, deliberately not the free-form ``tenant_conventions`` Markdown.
    # ``server_default=false`` in migration ``0077`` backfills pre-#3133
    # rows so the ``NOT NULL`` add-column is safe on a populated table.
    announce_gate_enabled: Mapped[bool] = mapped_column(
        sa.Boolean(),
        nullable=False,
        default=False,
        server_default=sa.false(),
    )
    # Per-tenant dispatch flight-recorder capture default (#3212, F1 of
    # ``docs/decisions/dispatch-flight-recorder.md``). Boolean NOT NULL
    # DEFAULT ``false`` -- OFF by default, following the
    # ``announce_gate_enabled`` precedent exactly (there is no "lab-class"
    # marker in the schema; a lab-class tenant is one an operator flips this
    # flag ON for at seeding / tenant administration). Read per-dispatch by
    # the cache-aware, fail-open resolver in
    # :mod:`meho_backplane.flight_recorder.config`; a per-target override
    # (:attr:`Target.flight_recorder_capture`) takes precedence, and the
    # global :attr:`~meho_backplane.settings.Settings.flight_recorder_enabled`
    # kill switch overrides everything. ``server_default=false`` in migration
    # ``0085`` backfills pre-#3212 rows so the ``NOT NULL`` add-column is safe
    # on a populated table. No index -- read by primary-key lookup on a cache
    # miss, never a filter predicate.
    flight_recorder_enabled: Mapped[bool] = mapped_column(
        sa.Boolean(),
        nullable=False,
        default=False,
        server_default=sa.false(),
    )
    # Per-tenant flight-recorder trace retention override in days (#3212, F4).
    # NULL -> use the global default
    # (:attr:`~meho_backplane.settings.Settings.flight_recorder_retention_days_default`,
    # 7 days); a lab-class tenant is configured with ``14`` at seeding. The
    # window is resolved at trace-write time and stamped onto
    # :attr:`DispatchTrace.expires_at`, so the retention reaper is a portable
    # ``WHERE expires_at < now()`` sweep and a later config change re-windows
    # only newly-written traces (debugging exhaust, not a record of account).
    # Nullable so the add-column is safe on a populated table.
    flight_recorder_retention_days: Mapped[int | None] = mapped_column(
        Integer,
        nullable=True,
        default=None,
    )
    # Per-tenant gate for the *agent* flight-recorder read surface (#3216, F5
    # of ``docs/decisions/dispatch-flight-recorder.md`` -- the operator
    # override that makes traces agent-readable through the narrow-waist
    # result-handle idiom). **Tri-state**, mirroring the
    # :attr:`Target.flight_recorder_capture` override shape:
    #
    # * ``None`` (default) -- inherit the per-tenant capture default
    #   (:attr:`flight_recorder_enabled`). This is what makes the gate "follow
    #   the F1 default (lab-on)": a lab-class tenant with capture ON exposes
    #   traces to agents by default, no second flag to set.
    # * ``True`` -- force agent-readable ON.
    # * ``False`` -- force agent-readable OFF while the operator plane keeps
    #   full access. The independent gate-off the F5 override requires:
    #   withhold traces from agents without turning capture (and thus operator
    #   visibility) off.
    #
    # Resolved by :func:`meho_backplane.flight_recorder.config.should_expose_to_agent`
    # (cache-aware, fail-open to "no agent exposure"). Nullable, so migration
    # ``0087`` needs no backfill. No index -- read by primary-key lookup on a
    # cache miss, never a filter predicate.
    flight_recorder_agent_readable: Mapped[bool | None] = mapped_column(
        sa.Boolean(),
        nullable=True,
        default=None,
    )
    # Per-tenant mail-recipient allowlist (#3499). A **narrowing** override on
    # top of the deployment-level ``MAIL_RECIPIENT_ALLOWLIST`` instance floor
    # (:mod:`meho_backplane.connectors.mail.allowlist`), evaluated in the
    # ``mail.send`` dispatch handler before the transport's instance screen.
    # Tri-state, but on a Text column rather than a Boolean:
    #
    # * ``NULL`` (default) -- **inherit**: no per-tenant narrowing; the
    #   instance floor alone governs this tenant's dispatched ``mail.send``.
    # * ``""`` (empty string) -- **deny**: the tenant's parsed allowlist is
    #   empty, so every dispatched ``mail.send`` for this tenant is refused
    #   (same inverted-default "empty ⇒ inert" semantics as the instance
    #   floor). This is the shared-instance containment lever: an untrusted
    #   tenant can be pinned to no mail while other tenants keep alert mail.
    # * a comma-separated address/domain string -- the recipients permitted
    #   for this tenant, still intersected with the instance floor at the
    #   transport (a tenant can only narrow, never widen past the floor).
    #
    # Read per dispatch by the cache-aware resolver in
    # :mod:`meho_backplane.connectors.mail.tenant_policy` (fail-**closed** to
    # deny on a read error, the opposite direction from the flight-recorder
    # resolver's fail-open: this is a delivery-authorization decision, so doubt
    # reduces exposure). The checks notifier's direct-import
    # ``transport.send_email`` path is not tenant-dispatched and keeps only the
    # instance floor. Nullable, so migration ``0101`` needs no backfill. No
    # index -- read by primary-key lookup on a cache miss, never a filter.
    mail_recipient_allowlist: Mapped[str | None] = mapped_column(
        Text,
        nullable=True,
        default=None,
    )
    # Per-tenant prices for agent models that MEHO's own price table
    # (``MODEL_PRICING``) does not know, for example an open model on a
    # model server the tenant runs itself (#5853). A map from model id to
    # ``{"input": "<USD>", "output": "<USD>"}`` per million tokens; the
    # prices are decimal strings, so no float rounding gets in. ``NULL``
    # means no prices. Read and written through
    # :mod:`meho_backplane.operations.tenant_model_prices`. A model in
    # ``MODEL_PRICING`` always keeps that price. Nullable, so migration
    # ``0138`` needs no backfill.
    agent_model_prices: Mapped[dict[str, object] | None] = mapped_column(
        _PORTABLE_JSON,
        nullable=True,
        default=None,
    )
    # Tenant setting of the run approval (#4126). ``True`` lets a run
    # approval list a target kind (a product, for example ``vcenter``) in
    # place of one target, so targets the run registers itself are covered.
    # ``False`` (default): every entry names one target or no target.
    # ``server_default=false`` in migration ``0143`` backfills existing rows.
    run_approval_target_kinds_enabled: Mapped[bool] = mapped_column(
        sa.Boolean(),
        nullable=False,
        default=False,
        server_default=sa.false(),
    )
    # Where the tenant keeps its lessons (#5976): the key of one docs
    # collection, the tenant's wiki loaded into a knowledge index.
    # ``search_knowledge`` and ``meho kb search`` also search it, and
    # ``add_to_knowledge`` says the lesson goes there as a candidate page
    # (:mod:`meho_backplane.kb.wiki_search`). ``NULL`` (default): lessons
    # live in MEHO only, as before. Nullable, so migration ``0150`` needs
    # no backfill.
    knowledge_wiki_collection: Mapped[str | None] = mapped_column(
        Text,
        nullable=True,
        default=None,
    )

    __table_args__ = (
        Index(
            "tenant_slug_idx",
            "slug",
            unique=True,
            postgresql_using="btree",
        ),
    )


class Target(Base):
    """A registered endpoint that MEHO agents may connect to.

    Per-tenant registry of SSH hosts, Kubernetes API servers, and
    other endpoints the governance layer mediates access to. The
    G0.3 CRUD layer (Tasks T2+) provisions these rows; the G0.3
    policy layer (Tasks T3+) evaluates them against operator
    permissions before yielding connection coordinates to an agent.

    ``tenant_id`` is NOT NULL — every target belongs to exactly one
    tenant. No FK to ``tenant.id`` in v0.2 by the same soft-FK
    discipline as ``audit_log.tenant_id``; the application layer
    enforces referential integrity at insert time until a tightening
    migration adds the FK.

    ``name`` is unique among *live* rows within a tenant (enforced by
    the named ``targets_tenant_name_idx`` partial unique b-tree,
    ``WHERE deleted_at IS NULL``). Operators reference targets by name
    in CLI commands and policy rules; the UUID is the stable
    cross-system identifier.

    ``aliases`` stores secondary names (DNS aliases, legacy hostnames)
    as a native ``TEXT[]`` on PostgreSQL (GIN-indexed for containment
    queries) and as a JSON array on SQLite. NULL means no aliases.

    ``extras`` is the forward-compat escape hatch for per-product
    structured fields that don't yet have first-class columns. v0.2
    always writes ``{}``; later tasks can write product-specific dicts.
    """

    __tablename__ = "targets"

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(),
        primary_key=True,
        default=uuid.uuid4,
    )
    # NOT NULL — every target belongs to exactly one tenant.
    # No FK clause in v0.2; application layer enforces integrity.
    tenant_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(),
        nullable=False,
    )
    name: Mapped[str] = mapped_column(Text, nullable=False)
    # NOT NULL; empty list means no aliases. TEXT[] on PG, JSON array on SQLite.
    # Using [] (never NULL) avoids NULL vs empty ambiguity and simplifies
    # = ANY(aliases) queries on PG.
    aliases: Mapped[list[str]] = mapped_column(
        _PORTABLE_ARRAY,
        nullable=False,
        default=list,
    )
    product: Mapped[str] = mapped_column(Text, nullable=False)
    # Operator-asserted product version, e.g. ``"9.0"``, ``"1.x"``.
    # Nullable so a fresh target without out-of-band version knowledge
    # can still be created and probed; once the probe succeeds the
    # authoritative ``fingerprint.version`` takes precedence at resolver
    # time (see
    # :func:`~meho_backplane.connectors.resolver.resolve_target_version`).
    # G0.15-T6 (#1215) ships this column to break the chicken-and-egg
    # the v0.7.0 dogfood surfaced (RDC #753, signal 6): every typed
    # connector except K8s required ``fingerprint.version`` to resolve,
    # but the probe needed the resolver to find a connector first. The
    # column is the operator-driven entry point; the wildcard
    # registrations fanned out to every typed connector in the same
    # PR are the always-resolvable fallback. Added by migration
    # ``0032``.
    version: Mapped[str | None] = mapped_column(Text, nullable=True)
    host: Mapped[str] = mapped_column(Text, nullable=False)
    port: Mapped[int | None] = mapped_column(Integer, nullable=True)
    fqdn: Mapped[str | None] = mapped_column(Text, nullable=True)
    secret_ref: Mapped[str | None] = mapped_column(Text, nullable=True)
    auth_model: Mapped[str] = mapped_column(
        Text,
        nullable=False,
        default="shared_service_account",
    )
    vpn_required: Mapped[bool] = mapped_column(
        sa.Boolean(),
        nullable=False,
        default=False,
    )
    # Whether connector dispatch verifies the target's TLS certificate
    # chain. Default-secure (``True``); ``False`` is the audited
    # per-target opt-out for self-signed / internal-CA appliances. This
    # column only *stores* the flag -- the dispatch path that reads it
    # (passing ``verify=<insecure SSLContext>`` to the pooled httpx
    # client) lands in #1781. ``server_default=true`` in migration
    # ``0044`` backfills pre-#1780 rows to the secure state so the
    # ``NOT NULL`` add-column is safe on a populated table.
    verify_tls: Mapped[bool] = mapped_column(
        sa.Boolean(),
        nullable=False,
        default=True,
        server_default=sa.true(),
    )
    # Per-target CA-trust pin: a PEM string carrying the CA / cert the
    # connector must trust for *this* target, on top of the global
    # ``SSL_CERT_FILE`` bundle. ``NULL`` (the default) means "no pin --
    # verify against the global bundle only". When set, dispatch builds a
    # context with ``ssl.SSLContext.load_verify_locations(cadata=<pem>)``
    # which keeps ``CERT_REQUIRED`` + ``check_hostname`` ON (the secure
    # govc-thumbprint pattern, #1784), so the chain + hostname are still
    # enforced -- against the pinned CA. This is the secure supersession
    # of ``verify_tls=false``: the two are mutually exclusive (a pin makes
    # the insecure opt-out unnecessary), enforced at the API layer. Added
    # by migration ``0045``; nullable, so the add-column is safe on a
    # populated table with no backfill (existing rows read back ``NULL`` =
    # unpinned). The dispatch path that consumes it lives in
    # :mod:`meho_backplane.connectors.adapters.http`.
    tls_ca_pin: Mapped[str | None] = mapped_column(Text, nullable=True)
    # Per-target TLS SNI / certificate-verification hostname, decoupled
    # from ``host`` (the TCP connect address + wire ``Host:`` header).
    # ``NULL`` (the default) means "derive the SNI / verify name from
    # ``host`` as today", so existing rows keep their behaviour
    # byte-identical. When set, dispatch keeps ``base_url=https://<host>``
    # (connect + ``Host`` = the IP a cert-CN-pinning appliance accepts)
    # and threads ``request(..., extensions={"sni_hostname": <name>})``
    # so httpcore drives ``server_hostname`` from the override -- the TLS
    # handshake offers it as SNI and verifies the presented cert's
    # CN/SAN against it. This lets an operator keep ``verify_tls=true``
    # (and optionally ``tls_ca_pin``) while routing ``Host: <IP>``,
    # instead of dropping to the insecure ``verify_tls=false`` to dodge a
    # hostname mismatch (#2002). Orthogonal to ``verify_tls`` /
    # ``tls_ca_pin`` -- it moves the verification *name*, not the trust
    # material or the verify on/off switch -- so there is no mutually
    # exclusive combination to reject. Added by migration ``0050``;
    # nullable, so the add-column is safe on a populated table with no
    # backfill. The dispatch path that consumes it lives in
    # :mod:`meho_backplane.connectors.adapters.http`.
    tls_server_name: Mapped[str | None] = mapped_column(Text, nullable=True)
    # Per-target secret field names (#3711): ``{connector_field: source_field}``.
    # When a connector reads field ``X`` from the target's secret, the
    # credential reader returns the secret's ``map.get(X, X)`` field instead.
    # Field names only, never a value. ``NULL`` means no map. Added by
    # migration ``0128``; nullable, so no backfill.
    secret_field_map: Mapped[dict[str, str] | None] = mapped_column(
        _PORTABLE_JSON,
        nullable=True,
        default=None,
    )
    extras: Mapped[dict[str, object]] = mapped_column(
        _PORTABLE_JSON,
        nullable=False,
        default=dict,
    )
    notes: Mapped[str | None] = mapped_column(Text, nullable=True)
    # Cached :class:`FingerprintResult` from the last successful probe.
    # NULL until first probe; the probe route persists
    # ``FingerprintResult.model_dump(mode='json')`` here. Added by
    # migration ``0009``. JSONB on PG, generic JSON (text) on SQLite.
    fingerprint: Mapped[dict[str, object] | None] = mapped_column(
        _PORTABLE_JSON,
        nullable=True,
        default=None,
    )
    # Operator override for the G0.6 resolver's tie-break ladder when
    # multiple connector impls advertise overlapping ``(product, version)``
    # ranges. Soft-FK to ``Connector.impl_id`` (no real FK in v0.2 — the
    # registry is in-process). Added by migration ``0009``.
    preferred_impl_id: Mapped[str | None] = mapped_column(Text, nullable=True)
    # Per-target dispatch flight-recorder capture override (#3212, F1 of
    # ``docs/decisions/dispatch-flight-recorder.md``). Tri-state:
    # ``NULL`` -> inherit the tenant default (:attr:`Tenant.flight_recorder_enabled`);
    # ``True`` -> force capture ON for this target regardless of the tenant
    # default; ``False`` -> force capture OFF. This is the "per-target override
    # in both directions" F1 requires. A first-class typed column (not a key in
    # :attr:`extras`) because the tri-state is a machine-read policy field, and
    # resolution precedence (per-target > per-tenant > global default) is
    # documented on :mod:`meho_backplane.flight_recorder.config`, mirroring the
    # :class:`BroadcastOverride` precedence shape. Nullable so the add-column is
    # safe on a populated table.
    flight_recorder_capture: Mapped[bool | None] = mapped_column(
        sa.Boolean(),
        nullable=True,
        default=None,
    )
    # The "high risk" mark and who set it: ``meho`` (MEHO found its own
    # component) or ``admin``. A target change never sets or clears it; the
    # register and change paths only add it
    # (:mod:`meho_backplane.targets.high_risk`). Added by migration ``0199``.
    high_risk: Mapped[bool] = mapped_column(
        sa.Boolean(),
        nullable=False,
        default=False,
        server_default=sa.false(),
    )
    high_risk_source: Mapped[str | None] = mapped_column(Text, nullable=True, default=None)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(UTC),
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(UTC),
    )
    # When a person last changed the target (create or update). A probe does
    # not move it. Every MEHO process drops the sign-ins it keeps for the
    # target when this value changes; ``updated_at`` also moves on each probe,
    # so it cannot be that signal. ``NULL`` on a row from before migration
    # ``0170`` is backfilled from ``updated_at``.
    connection_changed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
        default=lambda: datetime.now(UTC),
    )
    # Soft-delete timestamp. NULL → live row; non-NULL → wall-clock
    # time of the DELETE call. Written by ``DELETE /api/v1/targets/{name}``
    # (G0.14-T4 #1145); never rewritten. Every read path
    # (:func:`~meho_backplane.targets.resolver.resolve_target`, the
    # list endpoint, the dispatcher) filters
    # ``WHERE deleted_at IS NULL`` so a soft-deleted target is
    # invisible to the resolver while staying queryable from the
    # ``audit_log.target_id`` soft-FK (which would otherwise dangle).
    # Added by migration ``0028``.
    deleted_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
        default=None,
    )

    __table_args__ = (
        # Partial unique index: matches migration 0072's
        # op.create_index(..., unique=True, postgresql_where/sqlite_where).
        # The ``WHERE deleted_at IS NULL`` predicate scopes uniqueness to
        # live rows so a soft-deleted tombstone (migration 0029) no longer
        # occupies the name slot -- DELETE + POST of the same name now
        # succeeds while a live duplicate still collides (#2874). Using
        # Index rather than UniqueConstraint avoids Alembic autogenerate
        # drift (autogenerate sees constraint vs index as different objects);
        # the postgresql_where / sqlite_where pair keeps the predicate
        # matched on both dialects so autogenerate stays clean.
        Index(
            "targets_tenant_name_idx",
            "tenant_id",
            "name",
            unique=True,
            postgresql_using="btree",
            postgresql_where=sa.text("deleted_at IS NULL"),
            sqlite_where=sa.text("deleted_at IS NULL"),
        ),
        Index(
            "targets_tenant_product_idx",
            "tenant_id",
            "product",
            postgresql_using="btree",
        ),
        Index(
            "targets_aliases_gin_idx",
            "aliases",
            postgresql_using="gin",
        ),
        sa.CheckConstraint(
            "auth_model IN ('impersonation', 'shared_service_account', 'per_user')",
            name="ck_targets_auth_model",
        ),
        sa.CheckConstraint(
            "high_risk_source IS NULL OR high_risk_source IN ('meho', 'admin')",
            name="ck_targets_high_risk_source",
        ),
    )
