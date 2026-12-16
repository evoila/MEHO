# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group
# code-quality-allow: load-bearing registration surface. The three
# helpers (register_typed_operation, register_composite_operation,
# _register_in_session) are sequential phase pipelines — validate,
# derive handler_ref, fail-closed checks, resolve group, body-hash
# skip, embed, upsert. They share a 17-19-arg natural key + per-op
# metadata surface that the dispatcher and search_operations meta-tool
# read. Splitting them by phase forces every caller to thread the
# same args through a coordinator + four sub-helpers, which makes the
# upsert state machine harder to read, not easier. The two public
# helpers + the private upsert path stay colocated for that reason.

"""``register_typed_operation()`` / ``register_composite_operation()`` -- async upsert helpers.

G0.6-T4 (#395) of Initiative #388 shipped :func:`register_typed_operation`,
the helper typed connectors (VaultConnector, KubernetesConnector,
future bind9 / pfSense / Holodeck) call at init time -- once per
operation it exposes -- to upsert the row into ``endpoint_descriptor``
that the dispatcher (T5, #396) and the ``search_operations`` meta-tool
(T8, #399) read. G3.1-T4 (#504) added the sibling
:func:`register_composite_operation`, which writes the same table with
``source_kind="composite"`` for hand-authored composites that orchestrate
sub-ops via the :class:`~meho_backplane.operations.composite.DispatchChild`
contract. Both helpers share one private upsert path
(:func:`_register_in_session`) so the body-hash skip, group resolution,
and embedding logic stay in lock-step.

The registrar mechanism (:func:`register_typed_op_registrar` /
:func:`run_typed_op_registrars`) carries its v0.2 name for historical
reasons -- it's generic over any async registrar callable and accepts
composite registrants without modification. The rename to a
kind-neutral identifier is a documentation-only cleanup deferred to
v0.2.next; composite connector packages register against the existing
names today.

Algorithm
---------

For each ``(product, version, impl_id, op_id)`` natural key (with
``tenant_id IS NULL`` -- typed registrations are always built-in /
global):

1. Compose the embedding text from
   ``summary + description + custom_description + tags`` via
   :func:`~meho_backplane.operations.embed.build_embedding_text`.
2. SHA-256 the composed text into the incoming ``body_hash``.
3. Derive ``handler_ref`` from the supplied callable's
   ``__module__`` + ``__qualname__``. Reject closures /
   ``functools.partial`` / lambdas / nested defs -- the dispatcher
   resolves ``handler_ref`` at dispatch time via
   ``importlib.import_module + getattr``, which can only round-trip
   module-level functions and bound methods of a class registered
   via the connector registry.
4. Resolve ``group_key`` -> ``operation_group.id`` (lookup + create
   if absent, with ``review_status='enabled'`` for built-in groups).
5. Look up the existing ``endpoint_descriptor`` row by the natural
   key:

   * **No existing row** -- compute the embedding, INSERT the row
     with every field populated.
   * **Existing row, body unchanged** (recomputed hash of the
     persisted ``summary`` / ``description`` / ``custom_description``
     / ``tags`` matches the incoming hash) -- **skip the embedding
     compute**, UPDATE non-embedding fields (parameter_schema,
     response_schema, llm_instructions, handler_ref, group_id,
     tags-when-unchanged) when changed, advance ``updated_at``.
     ``safety_level`` and ``requires_approval`` only move up: a
     stricter value saved on the row (for example by an operator,
     #5037) stays. A ``custom_description`` or ``llm_instructions``
     that an admin edited (listed in ``admin_edited_fields``, #5321)
     also stays, and the embedding text uses the admin's description. The "skip re-embed"
     branch is the operationally critical path for connector init
     speed on restart -- a connector with 50 typed ops avoids 50
     ONNX inferences (~500-2500 ms total CPU) every pod restart
     when descriptions are unchanged.
   * **Existing row, body changed** -- compute the embedding,
     UPDATE every body-derived field plus ``embedding``. The same
     only-move-up rule applies to ``safety_level`` and
     ``requires_approval``.

6. Commit (helper-owned session) or flush (caller-owned session).

Idempotency invariant
---------------------

``register_typed_operation(...)`` called twice in a row with
identical args is a no-op for the embedding pipeline: one row in
the table, ``EmbeddingService.encode_one`` called exactly once
across both calls. The second call still UPDATEs ``updated_at`` so
operators can grep "when did this op last get reregistered"; the
expensive work (embedding) is skipped.

Handler dotted-path contract
----------------------------

``handler_ref`` is ``f"{handler.__module__}.{handler.__qualname__}"``
for module-level functions and ``f"{handler.__module__}.{handler.
__qualname__}"`` for bound methods (the bound-method form's
``__qualname__`` already includes the class -- ``"VaultConnector.
kv_read"`` -- which is what ``getattr`` chained resolution needs).

The dispatcher's resolution path (in T5) splits on ``.``, imports
the module via :func:`importlib.import_module`, then walks the
remaining path components via :func:`getattr`. Module-level
functions resolve in one ``getattr`` step; bound methods resolve in
two (class lookup, then unbound method); the dispatcher binds the
method against the connector instance the registry returns.

**Forbidden handler shapes** -- the helper rejects with
:class:`HandlerRefError`:

* **Closures / inner functions** -- ``__qualname__`` contains
  ``<locals>`` (Python's marker for any function defined inside
  another function). The dispatcher cannot reconstruct the
  enclosing scope's free variables from a dotted path.
* **Lambdas** -- ``__qualname__`` is ``"<lambda>"``. Same root
  cause as closures, plus the dispatcher can't introspect
  parameter intent.
* **Functools.partial wrappers** -- no ``__module__`` /
  ``__qualname__`` of their own; the wrapped target lives at
  ``.func`` but binding partial args at registration time defeats
  the dispatcher's parameter-validation contract.
* **Non-coroutine functions** -- typed ops must be ``async def``;
  the dispatcher always ``await``s the resolved callable.

The rejection happens at registration time, not dispatch time, so
operator-visible failures surface at app startup (lifespan crash on
the first connector init) rather than at first request -- the
fail-fast deployment shape the chassis tasks already established.
"""

from __future__ import annotations

import hashlib
import inspect
import uuid
from collections.abc import AsyncIterator, Awaitable, Callable, Iterable, Mapping
from contextlib import asynccontextmanager
from contextvars import ContextVar
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any, Literal, NamedTuple

import structlog
from sqlalchemy import delete, insert, select, update
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm.attributes import set_committed_value

from meho_backplane.connector_packages import connector_package_of
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import EndpointDescriptor, OperationGroup
from meho_backplane.operations._handler_resolve import import_handler
from meho_backplane.operations._left_out import (
    LeftOutOp,
    collect_left_out_ops,
    note_left_out_op,
    note_registered_op,
    publish_left_out_ops,
    without_written_keys,
)
from meho_backplane.operations._lookup import connector_key
from meho_backplane.operations.attribute_rules import LEVELS, OperationFacts
from meho_backplane.operations.built_in_check_upgrade import restore_built_in_check_defaults
from meho_backplane.operations.caller_address import (
    has_caller_address,
    raise_for_caller_address,
)
from meho_backplane.operations.catalog_release import record_catalog_release
from meho_backplane.operations.composite_invariant import (
    assert_registered_composites_have_no_ingested_dispatch,
)
from meho_backplane.operations.connector_declaration_check import (
    assert_connector_declarations_valid,
    collect_code_safety_levels,
    note_code_safety_level,
)
from meho_backplane.operations.dead_handler_sweep import retire_dead_handler_rows
from meho_backplane.operations.declared_effects import record_declared_effect
from meho_backplane.operations.embed import (
    build_embedding_text,
    compute_embedding_text_hash,
    encode_endpoint_text,
)
from meho_backplane.operations.level_fit import (
    Fit,
    below_table_allowed,
    fit_to_table,
    missing_facts,
    pin_of,
    read_says_yes,
    registration_facts,
    validate_level_reason,
)
from meho_backplane.operations.secret_ref import declare_secret_ref_inputs
from meho_backplane.operations.switch_registration import check_switch_names
from meho_backplane.retrieval.embedding import EmbeddingService
from meho_backplane.settings import get_settings
from meho_backplane.version import build_git_sha

if TYPE_CHECKING:
    from meho_backplane.connectors import OperationResult

__all__ = [
    "CompositeOpHandler",
    "HandlerRefError",
    "HandlerSignatureError",
    "TypedOpHandler",
    "clear_typed_op_registrars",
    "clear_typed_op_snapshot",
    "derive_handler_ref",
    "operation_catalog_write",
    "register_composite_operation",
    "register_typed_op_registrar",
    "register_typed_operation",
    "remove_built_in_connector_rows",
    "remove_built_in_operation_rows",
    "run_typed_op_registrars",
    "validate_composite_handler_signature",
]


#: Type alias for the no-arg async registrar callables connector
#: subpackages append at import time via
#: :func:`register_typed_op_registrar`. Each callable runs
#: :func:`register_typed_operation` for every typed op the connector
#: ships. Keyword args (e.g. ``embedding_service``) are passed by the
#: runner so tests can inject stubs without rebinding the registrar
#: itself.
type TypedOpRegistrar = Callable[..., Awaitable[None]]


# Module-scope registrar list. Connector subpackages append at import
# time (from their ``__init__.py``); the FastAPI lifespan
# (``meho_backplane.main.lifespan``) calls
# :func:`run_typed_op_registrars` after
# :func:`~meho_backplane.connectors.registry._eager_import_connectors`
# has walked the subpackages. The two-phase shape (sync import-time
# registration of v2 connector classes + async lifespan-time
# registration of typed ops) keeps every ``__init__.py`` sync while
# letting the typed-op upserts await on the DB + the embedding
# pipeline. The list is preserved across tests by default; the
# autouse fixture in ``tests/conftest.py`` only resets it when the
# test file explicitly drives the lifespan (e.g. via TestClient).
_TYPED_OP_REGISTRARS: list[TypedOpRegistrar] = []


def register_typed_op_registrar(registrar: TypedOpRegistrar) -> None:
    """Append *registrar* to the module-level typed-op registrar list.

    Called once per connector subpackage at Python module-import time
    so the lifespan-driven runner can iterate every shipped connector
    without explicit per-connector wiring in
    :mod:`meho_backplane.main`. The registrar itself is an async
    callable that runs :func:`register_typed_operation` for every op
    the connector exposes.

    Idempotency at runtime: the runner tolerates the same registrar
    appearing twice (it would just upsert the same row twice, which
    is itself a no-op for the embedding pipeline). The
    test-isolation fixture in ``tests/conftest.py`` clears the list
    between modules that drive the lifespan via TestClient so
    duplicate appends from re-imports don't accumulate.
    """
    _TYPED_OP_REGISTRARS.append(registrar)


def clear_typed_op_registrars() -> None:
    """Empty the registrar list. Test-only.

    Production code never calls this; the registrar list is a
    one-shot append at module-import time, and the lifespan is the
    only consumer. Tests that mock the lifespan (or that exercise
    the registrar runner in isolation) use this hook to start each
    test from an empty list.
    """
    _TYPED_OP_REGISTRARS.clear()


#: Per-process snapshot of the built-in descriptor + operation-group
#: rows the registrars produce, plus the registrar-set fingerprint it
#: was captured under. Populated on the first
#: :func:`run_typed_op_registrars` call **only when the
#: ``test_amortize_typed_op_registrars`` settings seam is on** (the test
#: conftest sets it; production never does). The row entries are plain
#: dicts of column-name -> value, captured by reading the rows back
#: after a real registrar pass, so the snapshot is generic over any
#: connector/registrar without coupling to a registrar's internals. The
#: fingerprint is the tuple of registrar dotted-paths the snapshot was
#: built from: a boot whose registrar set differs (a test mutated the
#: list before booting) re-captures rather than replaying a stale set.
#: ``None`` means "not yet captured".
_TypedOpSnapshot = tuple[
    tuple[str, ...],  # registrar-set fingerprint
    list[dict[str, Any]],  # operation_group rows
    list[dict[str, Any]],  # endpoint_descriptor rows
    frozenset[LeftOutOp],  # operations the pass left out
    frozenset[tuple[str, str, str, str]],  # keys the pass wrote
]
_TYPED_OP_SNAPSHOT: _TypedOpSnapshot | None = None


def _registrar_fingerprint() -> tuple[str, ...]:
    """Identity of the current registrar set — its dotted paths, in order."""
    return tuple(f"{r.__module__}.{r.__qualname__}" for r in _TYPED_OP_REGISTRARS)


def clear_typed_op_snapshot() -> None:
    """Drop the per-process descriptor/group snapshot. Test-only.

    The snapshot (see :data:`_TYPED_OP_SNAPSHOT`) is a per-worker cache
    fingerprinted on the registrar set it was captured from. A boot with
    a different registrar set re-captures automatically; this hook lets a
    test force a re-capture unconditionally. Production never calls it —
    the amortization seam is off, so the snapshot is never populated.
    """
    global _TYPED_OP_SNAPSHOT
    _TYPED_OP_SNAPSHOT = None


#: The group keys ``(product, version, impl_id, group_key)`` already handled
#: in the running registrar pass. Some connectors hand a different
#: ``when_to_use`` to the same group from different ops. Only the first
#: text of a pass is the group's code text, the same text a fresh install
#: writes, so later calls in the pass leave the row alone. ``None`` outside
#: a pass: then every call counts as the first.
_GROUPS_SEEN_IN_PASS: ContextVar[set[tuple[str, str, str, str]] | None] = ContextVar(
    "_GROUPS_SEEN_IN_PASS", default=None
)


def code_text_hash(text: str) -> str:
    """Return the SHA-256 hex digest of a group text, as stored in ``code_text_hash``."""
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


async def _run_registrars(
    *,
    embedding_service: EmbeddingService | None,
) -> None:
    """Invoke every registered registrar in order (the real, un-amortized pass)."""
    log = structlog.get_logger(__name__)
    token = _GROUPS_SEEN_IN_PASS.set(set())
    try:
        for registrar in _TYPED_OP_REGISTRARS:
            log.info(
                "typed_op_registrar_running",
                registrar=f"{registrar.__module__}.{registrar.__qualname__}",
            )
            await registrar(embedding_service=embedding_service)
    finally:
        _GROUPS_SEEN_IN_PASS.reset(token)


def _row_to_dict(row: Any) -> dict[str, Any]:
    """Snapshot one ORM row as a plain column-name -> value dict.

    Reads the mapped table's column names off the model so a future
    column addition is captured automatically (no hand-maintained field
    list). The values are detached primitives (UUID, str, list, dict,
    datetime) safe to re-`INSERT` into a different engine's session.
    """
    return {col.name: getattr(row, col.name) for col in row.__table__.columns}


async def _capture_typed_op_snapshot(
    session: AsyncSession,
    fingerprint: tuple[str, ...],
    left_out: frozenset[LeftOutOp],
    written: frozenset[tuple[str, str, str, str]],
) -> None:
    """Read the built-in descriptor + group rows into the per-process cache.

    Called once, immediately after the first real registrar pass under
    the amortization seam. Captures only the built-in
    (``tenant_id IS NULL``) typed/composite surface the registrars
    produce — never tenant-curated rows a test might have added — so the
    replay reconstructs exactly what a fresh boot's registrars would. The
    *fingerprint* (the registrar dotted-paths this pass ran) is stored
    alongside so a later boot with a different registrar set re-captures.
    """
    global _TYPED_OP_SNAPSHOT
    groups = (
        (await session.execute(select(OperationGroup).where(OperationGroup.tenant_id.is_(None))))
        .scalars()
        .all()
    )
    descriptors = (
        (
            await session.execute(
                select(EndpointDescriptor).where(
                    EndpointDescriptor.tenant_id.is_(None),
                    EndpointDescriptor.source_kind.in_(("typed", "composite")),
                )
            )
        )
        .scalars()
        .all()
    )
    _TYPED_OP_SNAPSHOT = (
        fingerprint,
        [_row_to_dict(g) for g in groups],
        [_row_to_dict(d) for d in descriptors],
        left_out,
        written,
    )


async def _replay_typed_op_snapshot(session: AsyncSession, snapshot: _TypedOpSnapshot) -> None:
    """Bulk-insert the cached snapshot into the boot's DB. The amortized path.

    Two ``INSERT ... VALUES (...)`` statements (groups first so the
    descriptors' ``group_id`` FK resolves) replace the ~90 per-op
    round-trips a full registrar pass costs.

    Idempotent like the real registrars: a no-op when the built-in rows
    already exist. The common case is a fresh per-test DB (the rows are
    absent), but a single test can boot the app twice against the *same*
    DB (e.g. two ``with TestClient(app)`` blocks) — the second boot finds
    the first boot's rows already present and must not re-insert them and
    trip the ``operation_group`` partial-unique index. Mirrors the
    natural-key-lookup short-circuit the un-amortized path already has.
    """
    _fingerprint, group_rows, descriptor_rows, left_out, written = snapshot
    # A replay runs no registrar, so the keys the captured pass wrote come
    # from the snapshot: a key some registrar wrote is not hidden.
    for op in without_written_keys(left_out, written):
        note_left_out_op(op)
    already_present = (
        await session.execute(
            select(EndpointDescriptor.id)
            .where(
                EndpointDescriptor.tenant_id.is_(None),
                EndpointDescriptor.source_kind.in_(("typed", "composite")),
            )
            .limit(1)
        )
    ).first()
    if already_present is not None:
        return
    if group_rows:
        await session.execute(insert(OperationGroup), group_rows)
    if descriptor_rows:
        await session.execute(insert(EndpointDescriptor), descriptor_rows)


async def run_typed_op_registrars(
    *,
    embedding_service: EmbeddingService | None = None,
) -> None:
    """Invoke every registered typed-op registrar in registration order.

    Called from the FastAPI lifespan after
    :func:`~meho_backplane.connectors.registry._eager_import_connectors`
    so every shipped connector has self-registered its registrar by
    the time the runner iterates. Registrars run sequentially — the
    embedding pipeline is single-threaded per process, and the
    descriptor upserts are quick (one DB round-trip per op on the
    skip-re-embed path) so parallelism would buy nothing.

    A failure in one registrar **propagates**: a connector that
    can't upsert its typed-op rows is a deploy bug, not a runtime
    condition, and should surface as a lifespan crash so the
    operator sees the CrashLoopBackOff rather than a quietly-broken
    dispatch. Operators reading the traceback see the connector's
    own module path in the registrar identity, which points at the
    failing op directly.

    One exception: an operation with a mark in its code that is not allowed
    does not fail its registrar: a mark that does not fit its risk level
    (for example ``hard_to_undo`` on a ``safe`` op), or a delete with no
    ``cannot_be_undone`` answer. Registration leaves that one op out with one
    ``operation_left_out`` log line, writes and deletes nothing for it,
    and the start goes on (:data:`_MARK_FIT_CHECKS`). Every other check of
    the op still runs and still stops the start.

    The ``embedding_service`` parameter is the test seam: production
    callers leave it ``None`` and each registrar resolves the
    process-wide singleton via the
    :func:`register_typed_operation` body; test callers (chassis
    integration tests) inject a stub so the suite doesn't pull the
    ONNX model on every run.

    Per-process amortization (test-only, #901)
    ------------------------------------------

    The unit suite boots the FastAPI app ~200+ times — once per
    app-booting test — and each boot re-runs every connector's
    registrar against a *fresh* per-test DB: ~90 ops x (group resolve +
    natural-key lookup + INSERT + flush). The work is identical every
    boot (deterministic op set, embeddings stubbed to a zero vector by
    the #771 seam), so it amortizes cleanly. When
    :attr:`Settings.test_amortize_typed_op_registrars` is set (only the
    conftest sets it), the **first** call runs the registrars for real
    then snapshots the built-in rows into :data:`_TYPED_OP_SNAPSHOT`;
    every **subsequent** call replays that snapshot as two bulk
    ``INSERT``s — ~100x cheaper per boot than a full pass (measured:
    ~105 ms -> ~1 ms per boot). Production leaves the seam off, so this
    branch never runs there: a pod boots once (the cache would never
    hit) and a stale cache could mask a registration change. This
    mirrors the schema-template amortization in ``tests/conftest.py``
    (#793/#898) — replay a once-computed artifact instead of recomputing
    it per test.

    Two-world invariant (#2252)
    ---------------------------

    After the descriptor rows are in place — via a real registrar pass or
    the amortized snapshot replay — every registered composite is swept for
    a two-world violation
    (:func:`~meho_backplane.operations.composite_invariant.assert_registered_composites_have_no_ingested_dispatch`):
    a code-shipped op whose declared sub-op resolves to an ``ingested`` row
    fails the boot closed. The sweep runs on **every** path (fresh pass and
    replay) because the violation is a function of live descriptor state,
    not of which registration path produced the rows.

    Dead-handler retirement (#3866)
    -------------------------------

    Before the invariant sweep, built-in typed/composite rows listed in
    :data:`~meho_backplane.operations.dead_handler_sweep.RETIRED_OPS` are
    deleted
    (:func:`~meho_backplane.operations.dead_handler_sweep.retire_dead_handler_rows`).
    These are rows an older release registered for an op this release
    removed; left in place, discovery advertises them and every call
    fails with ``handler_unreachable``. Rows the list does not name are
    kept even when their handler does not import here, so an older server
    sharing the database cannot delete ops a newer release owns.

    All or nothing (#5019)
    ----------------------

    Every step above runs in **one** database transaction, and the
    transaction commits only after the last step passed. The registrars
    write through that transaction (see :func:`_bind_catalog_session`). In
    the same transaction, :func:`~meho_backplane.operations.catalog_release.record_catalog_release`
    stores this release as the writer of the rows. When any step fails
    (one registrar, the retirement sweep or the invariant sweep), the
    transaction rolls back: no operation row changes, and a pod of the
    previous release that still serves keeps its own settings.

    This function commits as soon as the last step passed. The lifespan
    uses :func:`operation_catalog_write` instead, which holds the
    transaction open until the rest of the start (the background loops)
    succeeded too.
    """
    async with operation_catalog_write(embedding_service=embedding_service):
        pass


@asynccontextmanager
async def operation_catalog_write(
    *,
    embedding_service: EmbeddingService | None = None,
) -> AsyncIterator[None]:
    """Write the built-in operation rows; commit when the ``with`` block ends well.

    On entry, every step of :func:`run_typed_op_registrars` runs in one
    transaction: the registrars, the retirement sweep, the invariant
    sweep and the release stamp. The transaction then stays open while
    the ``with`` block runs, and commits only when the block ends without
    an exception. The lifespan puts the start of its background loops in
    the block, so a start that fails at any step, also after the rows
    were written, changes no operation row and no release stamp (#5019).

    When a step or the block fails, the session closes without a commit,
    which rolls everything back, and the log says
    ``operation_catalog_unchanged``.
    """
    # Imported here: the ingest package imports ``audit_cutover``, which
    # loads this module through the operations package. A top-level
    # import would be circular.
    from meho_backplane.operations.ingest.connector_op_classes import (
        apply_connector_op_classes,
        lock_marked_connectors,
    )

    try:
        async with get_sessionmaker()() as session:
            async with _bind_catalog_session(session):
                # First lock of the start: an ingest of a marked connector
                # takes the same lock first, so the two never wait in a circle.
                await lock_marked_connectors(session)
                with (
                    collect_code_safety_levels() as code_levels,
                    collect_left_out_ops() as left_out,
                ):
                    await _populate_catalog(
                        session, embedding_service=embedding_service, written=code_levels
                    )
                left_out_now = without_written_keys(left_out, code_levels)
                await retire_dead_handler_rows(session=session)
                await assert_registered_composites_have_no_ingested_dispatch(session=session)
                await assert_connector_declarations_valid(
                    session,
                    code_levels=code_levels,
                    left_out=left_out_now,
                    allow_missing_rows=get_settings().test_amortize_typed_op_registrars,
                )
                # A class a package declared for one connector's generic
                # operation goes on that connector's stored rows, in this
                # same transaction.
                await apply_connector_op_classes(session)
                await record_catalog_release(session)
                await _fail_start_for_test(session)
            # Before the yield: the block runs the background loops, so no
            # loop and no call may see a left-out op's stored row. A start
            # that fails after this point stops MEHO.
            publish_left_out_ops(left_out_now)
            yield
            await session.commit()
    except Exception as exc:
        structlog.get_logger(__name__).error(
            "operation_catalog_unchanged",
            reason="start-up registration failed; no operation row was changed",
            error_class=type(exc).__name__,
        )
        raise


async def _fail_start_for_test(session: AsyncSession) -> None:
    """Fail the start on purpose after the rows were written. Test-only.

    Runs only when ``MEHO_TEST_FAIL_START_AFTER_REGISTRATION`` is set. It
    first disables every built-in operation row in *session*, so the
    attempted change is visible and differs from the rows a good start
    writes, logs what it attempted, and then raises. The caller's
    transaction rolls back: the rows and the release stamp stay as the
    last good start left them. The CI proof on a throwaway install checks
    exactly that (#5024).
    """
    if not get_settings().test_fail_start_after_registration:
        return
    result = await session.execute(
        update(EndpointDescriptor)
        .where(
            EndpointDescriptor.tenant_id.is_(None),
            EndpointDescriptor.source_kind.in_(("typed", "composite")),
        )
        .values(is_enabled=False)
    )
    structlog.get_logger(__name__).warning(
        "operation_catalog_test_failure",
        reason="MEHO_TEST_FAIL_START_AFTER_REGISTRATION is set; failing the start on purpose",
        rows_changed=getattr(result, "rowcount", None),
        attempted_release=build_git_sha(),
    )
    raise RuntimeError(
        "start failed on purpose after registration: MEHO_TEST_FAIL_START_AFTER_REGISTRATION is set"
    )


#: The session of the start-up registration transaction while
#: :func:`_bind_catalog_session` is open. :func:`register_typed_operation`
#: and :func:`register_composite_operation` write through it when the
#: caller passes no session, so every registrar's rows land in one
#: transaction without each registrar threading a session.
_CATALOG_SESSION: ContextVar[AsyncSession | None] = ContextVar(
    "meho_operation_catalog_session", default=None
)


@asynccontextmanager
async def _bind_catalog_session(session: AsyncSession) -> AsyncIterator[None]:
    """Bind ``session`` for the registration helpers while the block runs.

    The binding ends with the block, before the caller commits, so a
    task the caller starts afterwards does not inherit a session that is
    about to close. Nothing here commits; the caller owns the session.
    """
    token = _CATALOG_SESSION.set(session)
    try:
        yield
    finally:
        _CATALOG_SESSION.reset(token)


async def remove_built_in_connector_rows(*, product: str, version: str, impl_id: str) -> None:
    """Delete the built-in operation and group rows of one typed connector.

    For a registrar whose operations exist only while a switch is on: with
    the switch off it calls this, so rows from a start with the switch on
    are not found, listed or called. Writes only through the start-up
    registration transaction (:func:`operation_catalog_write`); outside it
    (a registry check that runs a registrar with no database) it does
    nothing.
    """
    session = _CATALOG_SESSION.get()
    if session is None:
        return
    for model in (EndpointDescriptor, OperationGroup):
        await session.execute(
            delete(model).where(
                model.tenant_id.is_(None),
                model.product == product,
                model.version == version,
                model.impl_id == impl_id,
            )
        )


async def remove_built_in_operation_rows(
    *, product: str, version: str, impl_id: str, op_ids: Iterable[str]
) -> None:
    """Delete the built-in rows of some operations of one typed connector.

    Like :func:`remove_built_in_connector_rows`, for a registrar whose
    operations have a switch of their own while the rest of the connector
    stays. The group rows stay: the connector's other operations use them.
    """
    session = _CATALOG_SESSION.get()
    if session is None:
        return
    await session.execute(
        delete(EndpointDescriptor).where(
            EndpointDescriptor.tenant_id.is_(None),
            EndpointDescriptor.product == product,
            EndpointDescriptor.version == version,
            EndpointDescriptor.impl_id == impl_id,
            EndpointDescriptor.op_id.in_(list(op_ids)),
        )
    )


async def _run_typed_op_registrars(
    *,
    embedding_service: EmbeddingService | None = None,
) -> None:
    """Write the registrars' rows in one transaction, without the sweeps. Test seam."""
    async with get_sessionmaker()() as session:
        async with _bind_catalog_session(session):
            with collect_code_safety_levels() as written, collect_left_out_ops() as left_out:
                await _populate_catalog(
                    session, embedding_service=embedding_service, written=written
                )
        await session.commit()
    publish_left_out_ops(without_written_keys(left_out, written))


async def _populate_catalog(
    session: AsyncSession,
    *,
    embedding_service: EmbeddingService | None = None,
    written: Mapping[tuple[str, str, str, str], str],
) -> None:
    """Populate descriptor rows via a real registrar pass or the amortized replay.

    Runs inside :func:`_bind_catalog_session`; nothing here commits. Split
    from :func:`run_typed_op_registrars` so the sweeps run on every path
    regardless of which branch produced the rows.
    """
    if get_settings().test_amortize_typed_op_registrars:
        fingerprint = _registrar_fingerprint()
        snapshot = _TYPED_OP_SNAPSHOT
        if snapshot is not None and snapshot[0] == fingerprint:
            await _replay_typed_op_snapshot(session, snapshot)
            return
        # First call this process (or the registrar set changed since
        # capture): run for real, then capture the built-in rows so later
        # boots with the same registrar set replay the snapshot.
        with collect_left_out_ops() as left_out:
            await _run_registrars(embedding_service=embedding_service)
        for op in left_out:
            note_left_out_op(op)
        await session.flush()
        await _capture_typed_op_snapshot(
            session, fingerprint, frozenset(left_out), frozenset(written)
        )
        return

    await _run_registrars(embedding_service=embedding_service)


#: Type alias for typed-op handlers -- async callables returning a
#: result dict. The dispatcher binds the connector instance for
#: bound-method handlers, so the runtime signature seen by the
#: dispatcher post-binding is ``(target, params) -> Awaitable[dict]``;
#: the registration helper only inspects the bare callable's identity
#: and asyncness, not its parameter shape (the dispatcher validates
#: incoming params against ``parameter_schema`` at dispatch time).
#: A handler may also return an error :class:`OperationResult` with its
#: own ``error_code``; the dispatcher audits it and passes it through.
type TypedOpHandler = Callable[..., Awaitable[dict[str, Any] | OperationResult]]


#: Type alias for composite-op handlers. The dispatcher's composite
#: branch (:func:`~meho_backplane.operations._branches.dispatch_composite`)
#: invokes the handler with keyword args ``operator``, ``target``,
#: ``params``, and ``dispatch_child`` -- the last is a
#: :class:`~meho_backplane.operations.composite.DispatchChild` callable
#: the handler uses to recurse into sub-ops. The alias is permissive
#: (``Callable[..., Awaitable[dict]]``) for the same reason
#: :data:`TypedOpHandler` is: connector-bound methods carry a leading
#: ``self`` that disappears at bind time. The shape contract is
#: enforced at registration time by
#: :func:`validate_composite_handler_signature`, which asserts the
#: handler exposes a ``dispatch_child`` and/or a ``connector`` parameter
#: -- the sub-call-capability distinction from typed handlers (#2251
#: added the direct-session ``connector`` seam alongside
#: ``dispatch_child``). The result type widens to ``dict | OperationResult``
#: (#2256): a migrated write composite may return an ``OperationResult``
#: verbatim when its direct-session governance seam parks/denies an internal
#: write, and the dispatcher passes a handler-returned ``OperationResult``
#: straight through.
type CompositeOpHandler = Callable[..., Awaitable[dict[str, Any] | OperationResult]]


# Bounded enum for ``safety_level`` -- mirrors the DB CHECK constraint
# on :attr:`EndpointDescriptor.safety_level` so the helper rejects
# invalid values at the Python boundary rather than at commit time
# (where the IntegrityError message names the constraint, not the
# field that produced it). The rank orders the levels from least to
# most strict.
_SAFETY_RANK: dict[str, int] = {"safe": 0, "caution": 1, "dangerous": 2, "destructive": 3}
_VALID_SAFETY_LEVELS: frozenset[str] = frozenset(_SAFETY_RANK)

# The three kinds of call that no later call of the same connector undoes.
# Mirrors the DB CHECK on :attr:`EndpointDescriptor.hard_to_undo`.
_HARD_TO_UNDO_KINDS: frozenset[str] = frozenset({"deletes", "stops", "overwrites"})

# The two values of ``effect``. Mirrors the DB CHECK on
# :attr:`EndpointDescriptor.effect`.
_EFFECTS: frozenset[str] = frozenset({"read", "change"})

# The five values of ``credential``. Mirrors the DB CHECK on
# :attr:`EndpointDescriptor.credential`.
_CREDENTIALS: frozenset[str] = frozenset({"none", "read", "mint", "write", "use"})


class HandlerRefError(ValueError):
    """Raised when a typed handler's identity cannot be serialised to a dotted path.

    Inherits from :class:`ValueError` so existing ``except ValueError``
    blocks in connector init paths catch the failure without needing a
    targeted ``except HandlerRefError``. The targeted class still exists
    so tests can assert on the precise shape, and so operators reading
    a startup traceback see the class name that explains the failure
    mode immediately.
    """


class HandlerSignatureError(ValueError):
    """Raised when a typed/composite handler's parameter shape contradicts its registration.

    Symmetric cross-rejection: typed handlers (no ``dispatch_child``)
    registered via :func:`register_composite_operation` raise this with
    a "must accept 'dispatch_child' parameter" message; composite handlers
    (with ``dispatch_child``) registered via :func:`register_typed_operation`
    raise this with a "register via register_composite_operation instead"
    message. Both cases name the handler's dotted path so the operator
    can locate the misroute without grepping for the signature.

    The check runs at registration time -- not first dispatch -- so the
    failure surfaces during connector init (lifespan crash, operator
    sees the dotted path immediately) rather than as a
    :class:`TypeError` raised by the dispatcher branch when a handler
    is missing the expected keyword. The fail-fast deployment shape
    matches :class:`HandlerRefError`.

    Subclass of :class:`ValueError` so existing ``except ValueError``
    blocks in connector init paths catch it without a targeted
    ``except HandlerSignatureError``.
    """


def derive_handler_ref(handler: TypedOpHandler | CompositeOpHandler) -> str:
    """Derive the dotted Python path the dispatcher will import at dispatch time.

    Module-level functions resolve to ``f"{module}.{qualname}"`` --
    e.g. ``"meho_backplane.connectors.vault.ops.vault_kv_read"``.
    Bound methods resolve to ``f"{module}.{Class.method}"`` -- e.g.
    ``"meho_backplane.connectors.vault.connector.VaultConnector.kv_read"``
    -- because Python's ``__qualname__`` on a bound method already
    includes the class name, which the dispatcher's chained
    :func:`getattr` walk consumes.

    Rejection rules (see module docstring for the full rationale):

    * ``inspect.iscoroutinefunction(handler)`` must be true -- typed
      ops are async; the dispatcher always ``await``s the resolved
      callable.
    * ``__qualname__`` must not contain ``<locals>`` -- closures and
      inner functions cannot round-trip through the dispatcher's
      ``importlib`` resolution.
    * ``__qualname__`` must not be ``<lambda>`` -- lambdas have no
      stable dotted path and no introspectable parameter intent.
    * The handler must expose ``__module__`` and ``__qualname__`` --
      :class:`functools.partial` wrappers (and similar callable
      objects without these attrs) are rejected by the missing-attr
      :class:`HandlerRefError`.

    For bound methods the underlying ``__func__`` is what
    :func:`inspect.iscoroutinefunction` checks; we accept either
    pure async functions or coroutine-returning bound methods.
    """
    qualname = getattr(handler, "__qualname__", None)
    module = getattr(handler, "__module__", None)
    if not qualname or not module:
        raise HandlerRefError(
            "typed handlers must expose __module__ and __qualname__ "
            "(received an object missing one of them -- functools.partial "
            "wrappers and similar callables are not supported)"
        )
    # Lambda check before the closure check: a lambda defined inside
    # a function body has ``__qualname__`` like ``"outer.<locals>.<lambda>"``
    # -- both conditions match. The lambda message is the more
    # actionable one for the operator (it points at the literal
    # ``lambda x: ...`` syntax rather than at scope rules), so it wins.
    if qualname == "<lambda>" or qualname.endswith(".<lambda>"):
        raise HandlerRefError(
            "typed handlers must be named module-level functions or bound methods, not lambdas"
        )
    if "<locals>" in qualname:
        raise HandlerRefError("typed handlers must be module-level or bound methods, not closures")
    # ``iscoroutinefunction`` returns True for bound methods whose
    # underlying ``__func__`` is ``async def`` -- which is the
    # connector-handler shape we want.
    if not inspect.iscoroutinefunction(handler):
        raise HandlerRefError(
            f"typed handler {module}.{qualname} must be an async def "
            "(coroutine function); the dispatcher always awaits the "
            "resolved callable"
        )
    return f"{module}.{qualname}"


def _handler_parameter_names(handler: Any) -> list[str]:
    """Return the handler's parameter names with a leading ``self`` dropped.

    Mirrors the introspection
    :func:`~meho_backplane.operations._branches.dispatch_typed` runs at
    dispatch time -- ``inspect.signature(handler).parameters`` then drop
    a leading ``self`` so unbound-method handlers and bound methods that
    weren't rebound report the same shape. The bound-method case (the
    typical typed-connector ``self.kv_read`` pattern) has ``__self__``
    already absorbed before this helper sees the callable, so ``self``
    is only present on unbound methods.
    """
    sig = inspect.signature(handler)
    names = list(sig.parameters.keys())
    if names and names[0] == "self":
        names = names[1:]
    return names


def validate_composite_handler_signature(handler: Any) -> None:
    """Assert *handler* declares at least one sub-call capability.

    A composite is defined by *how it reaches its sub-ops*. The
    dispatcher offers two seams
    (:func:`~meho_backplane.operations._branches.dispatch_composite`),
    and a composite handler opts into either or both by declaring the
    matching parameter:

    * ``dispatch_child`` -- the catalog-routed
      :class:`~meho_backplane.operations.composite.DispatchChild`
      callable (audit-tree linkage, bounded recursion, per-sub-op
      policy/broadcast + param validation).
    * ``connector`` -- the direct-session substrate (#2251): the
      resolved connector instance, so the handler issues sub-calls
      through the connector's own session with no ``endpoint_descriptor``
      lookup.

    A handler declaring **neither** is not a composite -- it has no way
    to reach a sub-op -- and would surface the failure as a
    :exc:`TypeError` at first dispatch (missing keyword), late and with
    poor signal. Checking the signature at registration time fails fast
    with an operator-readable message and the handler's dotted path.

    Raises
    ------
    HandlerSignatureError
        Handler's parameters include neither ``dispatch_child`` nor
        ``connector``.
    """
    param_names = _handler_parameter_names(handler)
    if "dispatch_child" not in param_names and "connector" not in param_names:
        module = getattr(handler, "__module__", "<unknown>")
        qualname = getattr(handler, "__qualname__", repr(handler))
        raise HandlerSignatureError(
            f"composite handler {module}.{qualname} "
            f"must accept a 'dispatch_child' parameter "
            f"(per meho_backplane.operations.composite.DispatchChild) "
            f"and/or a 'connector' parameter (the resolved connector "
            f"instance, for direct-session sub-calls); "
            f"signature is ({', '.join(param_names)})"
        )


def _assert_handler_ref_resolvable(
    handler_ref: str,
    *,
    op_id: str,
    product: str,
    version: str,
    impl_id: str,
) -> None:
    """Fail-closed: ``handler_ref`` MUST resolve via the dispatcher's import walk.

    The dispatcher resolves ``handler_ref`` at dispatch time via
    :func:`~meho_backplane.operations._handler_resolve.import_handler`
    (``importlib.import_module`` + chained :func:`getattr`). A connector
    that registers an op whose ``handler_ref`` cannot resolve produces
    a ``handler_unreachable`` error at first dispatch -- which closed
    the bind9 G3.4 Initiative #367 green-but-hollow (#697): the
    integration lane was advisory, the per-op meta-tool test failed,
    and the Initiative closed anyway. #699 fixed the *binding* layer
    (MRO-aware :func:`is_unbound_method`); this guard fills the
    parallel #697 AC #3 line at the *resolvability* layer so a future
    connector cannot ship green with an unreachable handler_ref.

    Catches at registration time:

    * Typos / stale entries -- handler removed but registrar entry
      still references the dotted path.
    * Module path changes ``derive_handler_ref``'s ``{module}.{qualname}``
      shape doesn't anticipate (submodule re-exports, decorator wrapping).
    * Non-callable resolution -- e.g. a refactor that replaces an
      ``async def`` with a class attribute.

    Does **not** catch the precise #697 root cause (the resolver's
    MRO-aware unbound-method binding -- that's a runtime-binding
    question upstream of resolution). #699 fixed that at the binding
    layer; this guard is the parallel registration-time backstop.

    Raises
    ------
    HandlerRefError
        ``handler_ref`` does not resolve to a callable via
        :func:`import_handler`. Subclass of :class:`ValueError`; the
        registrar surfaces the original :exc:`ImportError` /
        :exc:`TypeError` as ``__cause__``.
    """
    try:
        import_handler(handler_ref)
    except (ImportError, TypeError) as exc:
        raise HandlerRefError(
            f"register_typed_operation: handler_ref {handler_ref!r} "
            f"(op_id={op_id!r}, product={product!r}, version={version!r}, "
            f"impl_id={impl_id!r}) does not resolve to a callable via "
            f"import_handler -- the dispatcher would surface this as "
            f"handler_unreachable at dispatch. Fail-closed at "
            f"registration so the connector cannot ship green with an "
            f"unreachable handler (#697 / #699)."
        ) from exc


def _reject_composite_handler(handler: Any) -> None:
    """Symmetric: typed registrations reject composite-shaped handlers.

    Run from :func:`register_typed_operation` so a misrouted composite
    surfaces at registration time. Inverse of
    :func:`validate_composite_handler_signature`. A handler with a
    ``dispatch_child`` parameter is a composite by signature; the typed
    branch would never pass that arg in, so the handler would crash on
    first dispatch with a confusing :exc:`TypeError`. Rejecting at
    registration produces a precise error pointing at the right helper.

    Raises
    ------
    HandlerSignatureError
        Handler exposes a ``dispatch_child`` parameter (composite shape).
    """
    param_names = _handler_parameter_names(handler)
    if "dispatch_child" in param_names:
        module = getattr(handler, "__module__", "<unknown>")
        qualname = getattr(handler, "__qualname__", repr(handler))
        raise HandlerSignatureError(
            f"typed registration of {module}.{qualname} rejected: "
            f"handler accepts 'dispatch_child' -- "
            f"register via register_composite_operation() instead"
        )


def _validate_op_id(op_id: str) -> str:
    """Validate ``op_id`` is a non-empty, non-whitespace string.

    The DB column is ``Text NOT NULL`` but the SQL layer would let
    ``""`` or ``"   "`` through; both would defeat the natural-key
    lookup the dispatcher runs (``op_id`` would not collide with a
    real op but ``search_operations``' BM25 ranker would return
    nonsense for it). Reject at the Python boundary.
    """
    if not isinstance(op_id, str) or not op_id.strip():
        raise ValueError(f"op_id must be a non-empty, non-whitespace string (received {op_id!r})")
    return op_id


def _raise_saved_settings(
    existing: EndpointDescriptor, *, safety_level: str, requires_approval: bool
) -> None:
    """Move the row's risk level and approval flag up, never down (#5037).

    A saved row may carry a stricter value than the registrar's default,
    for example one an operator set. Registration keeps it. A registrar
    that wants a lower value cannot lower it here; the operator edits the
    op instead.
    """
    if _SAFETY_RANK[safety_level] > _SAFETY_RANK[existing.safety_level]:
        existing.safety_level = safety_level
    existing.requires_approval = existing.requires_approval or requires_approval


def _validate_safety_level(safety_level: str) -> str:
    """Validate ``safety_level`` is one of the bounded enum values.

    Mirrors the DB CHECK constraint on
    :attr:`EndpointDescriptor.safety_level` so the helper rejects
    invalid values at the Python boundary rather than at commit time
    (where the :class:`IntegrityError` message names the constraint,
    not the field that produced it).
    """
    if safety_level not in _VALID_SAFETY_LEVELS:
        raise ValueError(
            f"safety_level must be one of {sorted(_VALID_SAFETY_LEVELS)} "
            f"(received {safety_level!r})"
        )
    return safety_level


def _validate_hard_to_undo(op_id: str, *, hard_to_undo: str | None) -> None:
    """Refuse a ``hard_to_undo`` value MEHO does not know. The message names the op."""
    if hard_to_undo is not None and hard_to_undo not in _HARD_TO_UNDO_KINDS:
        raise ValueError(
            f"op {op_id!r}: hard_to_undo must be one of {sorted(_HARD_TO_UNDO_KINDS)} "
            f"or None (received {hard_to_undo!r})"
        )


def _validate_effect(op_id: str, *, effect: str | None) -> None:
    """Refuse an ``effect`` value other than ``read`` or ``change``. The message names the op."""
    if effect is not None and (not isinstance(effect, str) or effect not in _EFFECTS):
        raise ValueError(
            f"op {op_id!r}: effect must be one of {sorted(_EFFECTS)} or None (received {effect!r})"
        )


def _validate_deletes(op_id: str, *, deletes: bool | None) -> None:
    """Refuse a ``deletes`` value other than True, False or None. The message names the op."""
    if deletes is not None and not isinstance(deletes, bool):
        raise ValueError(
            f"op {op_id!r}: deletes must be True, False or None (received {deletes!r})"
        )


def _validate_credential(op_id: str, *, credential: str | None) -> None:
    """Refuse a ``credential`` value MEHO does not know. The message names the op."""
    if credential is not None and (
        not isinstance(credential, str) or credential not in _CREDENTIALS
    ):
        raise ValueError(
            f"op {op_id!r}: credential must be one of {sorted(_CREDENTIALS)} or None "
            f"(received {credential!r})"
        )


def _validate_yes_no_facts(op_id: str, **facts: bool | None) -> None:
    """Refuse a yes/no fact other than True, False or None. The message names the op and fact."""
    for name, value in facts.items():
        if value is not None and not isinstance(value, bool):
            raise ValueError(
                f"op {op_id!r}: {name} must be True, False or None (received {value!r})"
            )


class _Marks(NamedTuple):
    """The risk level of an operation and the marks it sets in its code.

    *fit* is the comparison with the rule table (:func:`fit_to_table`);
    ``None`` skips the table checks. *declared* holds the nine declared facts.
    *address_mark* is whether the parameter schema marks an address
    (``x-meho-caller-address``). *level_reason* is the line that says why the
    level is above the rule table, or ``None``.
    """

    safety_level: str
    hard_to_undo: str | None
    changes_rights: bool | None
    deletes: bool | None = None
    cannot_be_undone: bool | None = None
    fit: Fit | None = None
    facts: OperationFacts | None = None
    declared: Mapping[str, object] | None = None
    address_mark: bool = False
    level_reason: str | None = None


def _hard_to_undo_on_safe(marks: _Marks) -> str | None:
    if marks.hard_to_undo is None or marks.safety_level != "safe":
        return None
    return (
        f"hard_to_undo={marks.hard_to_undo!r} on a 'safe' operation; a safe operation "
        "changes nothing, so it cannot be hard to undo. Give it a higher safety_level "
        "or leave hard_to_undo out"
    )


def _changes_rights_on_safe(marks: _Marks) -> str | None:
    if not marks.changes_rights or marks.safety_level != "safe":
        return None
    return (
        "changes_rights=True on a 'safe' operation; a safe operation changes nothing, "
        "so it cannot change rights. Give it a higher safety_level or leave "
        "changes_rights out"
    )


def _delete_without_undo_answer(marks: _Marks) -> str | None:
    if marks.deletes is not True or marks.cannot_be_undone is not None:
        return None
    return "a delete must answer cannot_be_undone with True or False"


def _built_in_fact_missing(marks: _Marks) -> str | None:
    if marks.fit is None or not marks.fit.built_in or marks.declared is None:
        return None
    if not (missing := missing_facts(marks.declared)):
        return None
    return f"a built-in operation declares all nine facts; it leaves out {', '.join(missing)}"


def _built_in_address_mark_differs(marks: _Marks) -> str | None:
    if marks.fit is None or not marks.fit.built_in or marks.declared is None:
        return None
    declared = marks.declared.get("caller_address")
    if declared is None or declared == marks.address_mark:
        return None
    return (
        f"caller_address={declared} does not match the parameter schema, which "
        f"{'marks' if marks.address_mark else 'does not mark'} an address "
        "(x-meho-caller-address)"
    )


def _built_in_read_says_yes(marks: _Marks) -> str | None:
    if marks.fit is None or not marks.fit.built_in or marks.facts is None:
        return None
    if not (yes := read_says_yes(marks.facts)):
        return None
    return f"effect='read' says yes to {', '.join(yes)}; a read changes nothing"


def _built_in_level_below_table(marks: _Marks) -> str | None:
    """Why a built-in level does not fit its pin, or is below the table, or ``None``.

    A pinned operation fits only at exactly its pinned level and approval
    mark, at any level: below, at or above the table.
    """
    fit = marks.fit
    if fit is None or not fit.built_in:
        return None
    if (pin := pin_of(fit)) is not None:
        if pin == (fit.level, fit.requires_approval):
            return None
        return (
            f"safety_level {fit.level!r} with requires_approval={fit.requires_approval} "
            f"is not its pin in operations/level_exceptions.py: {pin[0]!r} with "
            f"requires_approval={pin[1]}"
        )
    if LEVELS.index(fit.level) >= LEVELS.index(fit.table.level):
        return None
    if below_table_allowed(fit):
        return None
    return (
        f"safety_level {fit.level!r} is below the level of the rule table: "
        f"{fit.table.level!r} (rule {fit.table.rule})"
    )


def _built_in_level_above_table_without_reason(marks: _Marks) -> str | None:
    """Why a built-in level above the table is not allowed, or ``None``.

    A built-in operation may sit above the table only with a ``level_reason``.
    A pin does not stand in for the reason.
    """
    fit = marks.fit
    if fit is None or not fit.built_in or marks.level_reason is not None:
        return None
    if LEVELS.index(fit.level) <= LEVELS.index(fit.table.level):
        return None
    return (
        f"safety_level {fit.level!r} is above the level of the rule table: "
        f"{fit.table.level!r} (rule {fit.table.rule}); a built-in operation above "
        "the table says why in level_reason"
    )


#: The checks of an operation's marks against its risk level and against
#: each other (a delete must answer ``cannot_be_undone``), and of a
#: built-in operation's facts against the rule table. Each returns why the
#: marks do not fit, or ``None``. An operation that fails one is left out
#: at registration (:func:`_left_out_for_misfit`), and the start goes on.
#: The table checks leave out only a built-in operation
#: (:mod:`meho_backplane.operations.level_fit`). A new check is one more
#: entry here.
_MARK_FIT_CHECKS: tuple[Callable[[_Marks], str | None], ...] = (
    _hard_to_undo_on_safe,
    _changes_rights_on_safe,
    _delete_without_undo_answer,
    _built_in_fact_missing,
    _built_in_address_mark_differs,
    _built_in_read_says_yes,
    _built_in_level_below_table,
    _built_in_level_above_table_without_reason,
)


def _fit_marks(
    op_id: str,
    *,
    connector_id: str,
    handler_ref: str,
    parameter_schema: dict[str, Any],
    safety_level: str,
    level: str,
    approval: bool,
    hard_to_undo: str | None,
    declared: dict[str, Any],
    level_reason: str | None,
) -> _Marks:
    """The marks of an operation, with its comparison with the rule table."""
    facts = registration_facts(op_id, parameter_schema=parameter_schema, declared=declared)
    fit = fit_to_table(
        connector_id=connector_id,
        op_id=op_id,
        handler_ref=handler_ref,
        level=level,
        requires_approval=approval,
        facts=facts,
        declared=declared,
        level_reason=level_reason,
    )
    return _Marks(
        safety_level,
        hard_to_undo,
        declared["changes_rights"],
        deletes=declared["deletes"],
        cannot_be_undone=declared["cannot_be_undone"],
        fit=fit,
        facts=facts,
        declared=declared,
        address_mark=has_caller_address(parameter_schema),
        level_reason=level_reason,
    )


def _left_out_for_misfit(
    *,
    product: str,
    version: str,
    impl_id: str,
    op_id: str,
    handler_ref: str,
    marks: _Marks,
) -> bool:
    """Leave *op_id* out when its marks do not fit (:data:`_MARK_FIT_CHECKS`); ``True`` if so.

    MEHO writes and deletes nothing for a left-out op. A row that an earlier
    start, an import or a tenant stored under that key stays as it is. The
    start keeps the key, so the lookups hide the stored built-in typed or
    multi-step row under it (unless a registrar wrote that key in the same
    start), and a call answers ``operation_left_out``
    (:mod:`meho_backplane.operations._left_out`).
    One log line names the op, its connector and every reason.
    """
    key = LeftOutOp(product, version, impl_id, op_id, connector_package_of(handler_ref))
    reasons = [r for check in _MARK_FIT_CHECKS if (r := check(marks)) is not None]
    if not reasons:
        note_registered_op(key)
        return False
    structlog.get_logger(__name__).error(
        "operation_left_out",
        op_id=op_id,
        product=product,
        version=version,
        impl_id=impl_id,
        connector_package=key.owner_package,
        reason="; ".join(reasons),
    )
    note_left_out_op(key)
    return True


def _check_registration(
    op_id: str,
    *,
    parameter_schema: dict[str, Any],
    safety_level: str,
    requires_approval: bool,
) -> tuple[str, bool]:
    """Run the checks of a registration that read no stored row; return the final level.

    They run for every op, also for one that is then left out, so a second
    fault stops the start with its own message. Returns the risk level and
    approval flag after a parameter that holds an address MEHO connects to
    raised them.
    """
    # #3198 fail-fast: the destructive tier is human-approval-always by
    # construction, so a descriptor that declares ``safety_level="destructive"``
    # with ``requires_approval=False`` is inconsistent — it would (absent the
    # dispatcher's own destructive park) invite the auto-execute path. Refuse
    # it at registration time rather than let an ill-declared row exist. This
    # is belt-and-suspenders with the runtime guarantee in
    # ``_non_agent_verdict`` (which parks the destructive tier for every
    # non-agent principal regardless of this flag).
    if safety_level == "destructive" and not requires_approval:
        raise ValueError(
            f"op {op_id!r} declares safety_level='destructive' but "
            "requires_approval=False; the destructive tier is "
            "human-approval-always — register it with requires_approval=True"
        )
    # A parameter that holds an address MEHO connects to raises the op to at
    # least ``caution`` with approval, whatever the registrar declared.
    level, approval = raise_for_caller_address(
        parameter_schema, safety_level=safety_level, requires_approval=requires_approval
    )
    # A parameter switch name that MEHO does not know stops the op from
    # registering, so a typo never shows a parameter.
    check_switch_names(parameter_schema, op_id=op_id)
    # An input that names a secret in Vault makes a call that sets it wait
    # for a person, and its approval card reads nothing.
    declare_secret_ref_inputs(op_id, parameter_schema)
    return level, approval


def _validate_when_to_use_pairing(group_key: str | None, when_to_use: str | None) -> str | None:
    """Validate the ``group_key`` / ``when_to_use`` pairing at the boundary.

    Pairing rules (G0.9-T4a #731):

    * ``group_key`` is set -> ``when_to_use`` MUST be a non-empty,
      non-whitespace string. Empty / whitespace-only / ``None`` raises
      :class:`ValueError`. This catches the original Signal #5 failure
      mode: the auto-derive default at the
      ``operation_group.when_to_use`` column used to swallow any
      missing-blurb call as a generic ``"Operations grouped under …"``
      placeholder; killing the default at this boundary makes a
      missing curation impossible to ship silently.
    * ``group_key`` is ``None`` -> ``when_to_use`` MUST be ``None`` or
      an empty / whitespace-only string. Empty strings are normalised
      to ``None`` here (returned by this helper) to keep the contract
      symmetrical: callers cycling through ``spec.when_to_use or None``
      see the same shape, and any meaningful blurb on an ungrouped op
      is rejected (the prose would be persisted nowhere since no
      :class:`OperationGroup` row exists to attach it to).

    The signature-level contract (the public helpers' kwarg-required
    shape) raises :class:`TypeError` on entirely-omitted kwargs;
    this helper covers the runtime-paired case.

    Returns
    -------
    str | None
        The validated (and, when ``group_key is None``, normalised)
        ``when_to_use`` value. Callers should reassign:
        ``when_to_use = _validate_when_to_use_pairing(group_key, when_to_use)``.
    """
    if group_key is not None:
        if not isinstance(when_to_use, str) or not when_to_use.strip():
            raise ValueError(
                "when_to_use must be a non-empty, non-whitespace string when "
                f"group_key is set (group_key={group_key!r}, "
                f"when_to_use={when_to_use!r})"
            )
        return when_to_use
    # group_key is None: normalise empty / whitespace-only strings to None
    # so the contract stays symmetric with the spec.when_to_use or None
    # idiom; reject any meaningful non-empty blurb.
    if when_to_use is None:
        return None
    if not isinstance(when_to_use, str):
        raise ValueError(
            "when_to_use must be None when group_key is None (no operation "
            f"group row exists to attach the blurb to; received "
            f"when_to_use={when_to_use!r})"
        )
    if not when_to_use.strip():
        return None
    raise ValueError(
        "when_to_use must be None when group_key is None (no operation "
        f"group row exists to attach the blurb to; received "
        f"when_to_use={when_to_use!r})"
    )


async def _resolve_or_create_group(
    session: AsyncSession,
    *,
    product: str,
    version: str,
    impl_id: str,
    group_key: str,
    when_to_use: str,
    now: datetime,
) -> uuid.UUID:
    """Look up or create an :class:`OperationGroup` row for a built-in/global group.

    Typed-connector groups are always ``tenant_id IS NULL`` -- the
    connector ships them as part of the built-in surface, not a
    tenant-curated curation. ``review_status='enabled'`` because the
    operator-review queue (G0.7) doesn't gate typed registrations:
    the typed connector author already vouched for the group at code
    review time.

    Auto-derivation of ``name`` from ``group_key`` is intentionally
    minimal -- a humanised title-case of the dotted key. ``when_to_use``
    is **caller-supplied** (G0.9-T4a #731): every connector must hand
    in a curated blurb so the operator-facing
    ``list_operation_groups`` (T8) surface never shows the legacy
    auto-derive placeholder. The previous default
    (``"Operations grouped under '<key>' for <product> <impl>."``) was
    the Signal #5 cause from the 2026-05-20 RDC dogfood; killing the
    default at this boundary makes the structural gap impossible to
    silently re-introduce.

    Text refresh on the existing-row branch (#4332): the row keeps the
    SHA-256 of the code text MEHO last wrote (``code_text_hash``). When
    the row's text still matches that hash, no operator changed it, so a
    new code text replaces it. When an operator edited the text
    (``meho connector edit-group``), the hash no longer matches and the
    row stays as the operator wrote it, also when a later code text
    happens to equal the operator's text. The write is a conditional
    ``UPDATE``: it only lands when the row still holds the text and hash
    read above, so an operator edit saved through another instance in
    between is kept. See :func:`_refresh_code_text`.

    Concurrency note: two concurrent connectors registering against
    the same ``group_key`` race here. The partial unique index
    ``operation_group_global_idx`` (migration ``0005``) catches the
    race at flush time; the loser sees :class:`IntegrityError` and
    re-reads the row. v0.2 connector init is single-threaded per pod
    (lifespan startup runs registrations sequentially), so the race
    is a theoretical concern rather than an observed one -- the
    retry shim lives at the caller (G3 connector packages can wrap
    their init in their own retry) rather than here.
    """
    result = await session.execute(
        select(OperationGroup).where(
            OperationGroup.tenant_id.is_(None),
            OperationGroup.product == product,
            OperationGroup.version == version,
            OperationGroup.impl_id == impl_id,
            OperationGroup.group_key == group_key,
        )
    )
    existing = result.scalar_one_or_none()
    seen = _GROUPS_SEEN_IN_PASS.get()
    key = (product, version, impl_id, group_key)
    first_in_pass = seen is None or key not in seen
    if seen is not None:
        seen.add(key)
    if existing is not None:
        if first_in_pass:
            await _refresh_code_text(session, existing, when_to_use, now)
        return existing.id

    # Title-case the dotted key for the default name -- ``"vm-lifecycle"``
    # -> ``"Vm Lifecycle"``, ``"kv"`` -> ``"Kv"``. The result is
    # operator-readable enough as a placeholder; connectors that care
    # about presentation override the row out-of-band.
    name = group_key.replace("-", " ").replace("_", " ").replace(".", " ").title()
    group = OperationGroup(
        id=uuid.uuid4(),
        tenant_id=None,
        product=product,
        version=version,
        impl_id=impl_id,
        group_key=group_key,
        name=name,
        when_to_use=when_to_use,
        code_text_hash=code_text_hash(when_to_use),
        review_status="enabled",
        created_at=now,
        updated_at=now,
    )
    session.add(group)
    # Flush so ``group.id`` is populated for the descriptor's FK.
    await session.flush()
    return group.id


async def _refresh_code_text(
    session: AsyncSession, group: OperationGroup, code_text: str, now: datetime
) -> None:
    """Bring an existing group row up to the current code text, unless an operator edited it.

    * The row's hash is set and does not match its text: an operator
      edited the text. Leave the row alone, also when ``code_text`` now
      equals the operator's text. Storing that hash would make the row
      look like MEHO wrote it, and the next code text would overwrite
      the operator's choice.
    * The row already holds ``code_text``: only store its hash, so a later
      code change can refresh the row.
    * The row's text matches its stored hash: MEHO wrote it and no
      operator changed it. Write ``code_text`` and its hash.
    * Otherwise (no hash and a text MEHO cannot prove it shipped): leave
      the row alone.

    The write is a conditional ``UPDATE`` on the text and hash the row
    held when it was read. During a rolling update an operator can save
    an edit through another instance between that read and this write.
    The ``UPDATE`` then matches no row, and the edit is kept.
    """
    old_text = group.when_to_use
    old_hash = group.code_text_hash
    new_hash = code_text_hash(code_text)
    if old_hash is not None and old_hash != code_text_hash(old_text):
        return
    if old_text == code_text:
        if old_hash == new_hash:
            return
        values: dict[str, Any] = {"code_text_hash": new_hash}
    elif old_hash is None:
        return
    else:
        values = {"when_to_use": code_text, "code_text_hash": new_hash, "updated_at": now}
    unchanged_hash = (
        OperationGroup.code_text_hash.is_(None)
        if old_hash is None
        else OperationGroup.code_text_hash == old_hash
    )
    result = await session.execute(
        update(OperationGroup)
        .where(
            OperationGroup.id == group.id,
            OperationGroup.when_to_use == old_text,
            unchanged_hash,
        )
        .values(**values)
        .execution_options(synchronize_session=False)
    )
    log = structlog.get_logger(__name__).bind(
        product=group.product,
        version=group.version,
        impl_id=group.impl_id,
        group_key=group.group_key,
    )
    # ``rowcount`` is typed only on the concrete ``CursorResult`` the
    # runtime returns, as in ``checks/repository.py``.
    rowcount: int = result.rowcount  # type: ignore[attr-defined]
    if rowcount != 1:
        log.info("operation_group_text_refresh_skipped", reason="row changed since read")
        return
    for column, value in values.items():
        set_committed_value(group, column, value)
    if "when_to_use" in values:
        log.info("operation_group_text_refreshed")


# Pre-existing G0.6-T4 #395 public-API helper; G0.9-T4a #731 adds only the
# ``when_to_use`` kwarg + docstring section + one pairing-validator call.
# Splitting kwargs validation / session-owned vs. caller-owned dispatch
# into helpers is deferred so this signature-only change stays minimally
# invasive. code-quality-allow: pre-existing pre-G0.9 function length
async def register_typed_operation(
    *,
    product: str,
    version: str,
    impl_id: str,
    op_id: str,
    handler: TypedOpHandler,
    summary: str,
    description: str,
    parameter_schema: dict[str, Any],
    when_to_use: str | None,
    response_schema: dict[str, Any] | None = None,
    group_key: str | None = None,
    tags: list[str] | None = None,
    safety_level: Literal["safe", "caution", "dangerous", "destructive"] = "safe",
    requires_approval: bool = False,
    hard_to_undo: Literal["deletes", "stops", "overwrites"] | None = None,
    changes_rights: bool | None = None,
    credential: Literal["none", "read", "mint", "write", "use"] | None = None,
    caller_address: bool | None = None,
    effect: Literal["read", "change"] | None = None,
    deletes: bool | None = None,
    cannot_be_undone: bool | None = None,
    runs_caller_code: bool | None = None,
    turns_off_safeguard: bool | None = None,
    interrupts_service: bool | None = None,
    level_reason: str | None = None,
    llm_instructions: dict[str, Any] | None = None,
    custom_description: str | None = None,
    session: AsyncSession | None = None,
    embedding_service: EmbeddingService | None = None,
) -> None:
    """Upsert a typed operation into ``endpoint_descriptor``. Skip re-embed on unchanged text.

    Parameters
    ----------
    product, version, impl_id, op_id
        Natural-key coordinates. ``op_id`` must be a non-empty
        non-whitespace string; the validation runs at the Python
        boundary so the failure mode is :class:`ValueError` with a
        field-named message rather than a DB-side
        :class:`IntegrityError` further down the stack.
    handler
        The async callable the dispatcher will route to at dispatch
        time. Must be a module-level function or a bound method --
        closures, lambdas, and :class:`functools.partial` wrappers
        are rejected with :class:`HandlerRefError` (a
        :class:`ValueError` subclass). The dotted path is derived
        from ``handler.__module__`` + ``handler.__qualname__``.
    summary, description
        Operator-facing prose. The two columns feed the BM25 half of
        :func:`~meho_backplane.operations.search_operations` (G0.6-T6,
        not yet shipped) and -- combined with ``custom_description``
        and ``tags`` -- form the embedding text. Quality matters
        operationally: a vague summary degrades retrieval ranking.
    parameter_schema, response_schema
        JSON Schema 2020-12 documents. The dispatcher (T5) validates
        inbound params against ``parameter_schema`` before routing;
        ``response_schema`` is informational in v0.2.
    when_to_use
        **Required** kwarg (no default, since G0.9-T4a #731). Curated
        prose answering *"which group should I search for the
        question I have?"*; persisted onto the
        :class:`OperationGroup` row when the helper has to create one.
        Pairing rules:

        * ``group_key`` set -> ``when_to_use`` must be a non-empty,
          non-whitespace string.
        * ``group_key=None`` -> ``when_to_use`` must be ``None`` (no
          group row exists to attach the blurb to).

        The previous auto-derive default
        (``"Operations grouped under '<key>' for <product> <impl>."``)
        was Signal #5 from the 2026-05-20 RDC dogfood -- removing it
        forces every connector author to ship a real blurb. T4b #732
        replaces the placeholder strings T4a inserts at the existing
        call sites with curated content.
    group_key
        Optional grouping handle (e.g. ``"vm-lifecycle"``, ``"kv"``).
        Resolved to an existing :class:`OperationGroup` row or a new
        one created with ``review_status='enabled'``. ``None`` leaves
        ``group_id`` NULL (ungrouped op).
    when_to_use
        Optional curated agent-actionable prose explaining *when to
        pick this group* over the other groups the same connector
        exposes -- the question an LLM client tries to answer before
        calling ``search_operations`` for a specific op. Surfaced
        verbatim by ``list_operation_groups`` (T8). When supplied on
        the first registration into a group, it's written to the new
        :class:`OperationGroup` row's ``when_to_use`` column; on
        subsequent registrations into an existing group, the helper
        UPDATEs the row only when the string differs (so curation
        edits in a code-only PR like T4b #732 land on restart).
        ``None`` falls back to the auto-derive default the row's
        first writer used (kept during the T4b → T4a #731 transition;
        T4a removes the fallback and makes the kwarg required).
    tags
        Optional list of short keyword tags (e.g.
        ``["read-only", "cluster"]``). Part of the embedding text;
        empty list and ``None`` are equivalent for the embedding
        computation but the column is NOT NULL with default ``[]``.
    safety_level
        ``"safe"`` (default), ``"caution"``, or ``"dangerous"``. The
        policy gate consumes this; safe ops execute under the
        default-allow policy. A parameter marked with
        ``x-meho-caller-address: true`` raises the op to at least
        ``caution`` with ``requires_approval=True``
        (:mod:`meho_backplane.operations.caller_address`).
    requires_approval
        When ``True``, the dispatcher writes an audit row in
        ``status='pending'`` and waits for operator decision before
        executing. Independent of ``safety_level``.
    hard_to_undo
        ``"deletes"``, ``"stops"`` or ``"overwrites"`` when a call can
        delete, stop or overwrite something and no later call of the same
        connector brings it back. ``None`` (default) otherwise. Any other
        word raises :class:`ValueError`. When the mark does not fit the
        risk level (for example on a ``safe`` op), nothing raises: the op is
        left out and hidden, nothing is written or deleted for it, and one
        ``operation_left_out`` log line names it (see
        :data:`_MARK_FIT_CHECKS`). Stored on the row; see
        ``docs/codebase/policy-classification.md``.
    changes_rights
        ``True`` when a call gives or takes rights, a login or an access
        policy in the target system; ``False`` when it does not. ``None``
        (default) means not declared. ``True`` is refused on a ``safe`` op.
        Stored on the row.
    credential
        The kind of credential a call handles: ``"read"`` (the answer can
        hold a secret value), ``"mint"`` (it makes a new credential and
        returns it), ``"write"`` (it sets or stores a password, key, token
        or certificate), ``"use"`` (the request carries a secret, or MEHO
        sends a stored secret, but nothing is written) or ``"none"``.
        ``None`` (default) means not declared. Any other word raises
        :class:`ValueError`. Stored on the row. The op id never decides it.
    caller_address
        ``True`` when a parameter is a host or a web address that MEHO or
        the target connects to; ``False`` when none is. ``None`` (default)
        means not declared. For a built-in operation it must match the
        ``x-meho-caller-address`` mark of the parameter schema. Stored on
        the row.
    effect
        ``"read"`` when, with any parameters, a call changes nothing in the
        target system and nothing in MEHO's stores (MEHO's own record of
        the call does not count); ``"change"`` otherwise. ``None``
        (default) means not declared. Any other word raises
        :class:`ValueError`. Stored on the row; the rule table reads it.
    deletes
        ``True`` when a call removes an object, an entry or a membership,
        in the target system or in a MEHO store; ``False`` when it does
        not. ``None`` (default) means not declared. Stored on the row; the
        rule table reads it. An op with ``deletes=True`` must also answer
        ``cannot_be_undone``; without the answer it is left out at
        registration (:data:`_MARK_FIT_CHECKS`).
    cannot_be_undone
        ``True`` when, after a call, no later call of the same connector
        brings the old state back with nothing lost.
    runs_caller_code
        ``True`` when a parameter is code, a command or a query that the
        target runs as given (a shell command, a script, SQL).
    turns_off_safeguard
        ``True`` when a call can turn off a protection: logging, audit, a
        backup, a lock, a password rule.
    interrupts_service
        ``True`` when a call stops, restarts or moves running work that a
        later call of the same connector brings back.

        Each of these four is ``True``, ``False`` or ``None`` (default, not
        declared); any other value raises :class:`ValueError`. Stored on
        the row.

        The rule table (:mod:`meho_backplane.operations.attribute_rules`)
        gives the lowest level for the facts. A built-in operation (its
        handler in MEHO's own code) is left out when it leaves out one of
        the nine facts (``effect``, ``credential``, ``changes_rights``,
        ``caller_address``, ``deletes``, ``cannot_be_undone``,
        ``runs_caller_code``, ``turns_off_safeguard`` and
        ``interrupts_service``), when its ``caller_address`` does not match
        the address mark, when a read says yes to a change fact, or when its
        level is below the table. Any
        other operation (a
        connector package) keeps its level and its approval mark; a missing
        fact, or a level below the table, gives one warning
        (:mod:`meho_backplane.operations.level_fit`).
    level_reason
        One line that says why the level is above the rule table. A
        built-in operation above the table is left out without it
        (:data:`_MARK_FIT_CHECKS`); any other operation may leave it out.
        The warning for a level above the table carries it. Not stored.
    llm_instructions
        Optional structured agent guidance ("when to call",
        "parameter hints", "output format"). The agent prompt
        construction in the meta-tools (T8) inlines this verbatim
        when the LLM is choosing the op.
    custom_description
        Operator-authored override applied at G0.7 ingest-review
        time. For typed registrations this is always ``None`` from
        the connector itself -- typed connectors don't have a review
        queue -- but the column carries the same shape so a future
        operator-admin UI can edit it without a schema change.
    session
        Optional caller-owned :class:`AsyncSession`. When provided
        the helper does **not** commit -- the caller controls
        transaction boundaries. When ``None`` and the start-up
        registration transaction is open (:func:`run_typed_op_registrars`),
        the helper writes through that transaction and does not commit
        (#5019). Otherwise it opens its own session, commits, and closes.
    embedding_service
        Optional caller-supplied :class:`EmbeddingService`. Test
        seam; production callers leave ``None`` so the helper
        resolves the process-wide singleton.

    Returns
    -------
    None
        The helper is fire-and-forget at the call site -- connector
        init code calls it for every op it exposes and doesn't read
        the result. The dispatcher reads the table directly.

    Raises
    ------
    TypeError
        ``when_to_use`` omitted entirely (signature-level required
        kwarg; the no-default contract is the structural fix from
        G0.9-T4a #731).
    ValueError
        ``op_id`` empty / whitespace, ``safety_level`` not in the
        bounded enum, ``hard_to_undo`` or ``effect`` an unknown word, or the
        ``group_key`` / ``when_to_use`` pairing
        contract is violated (see ``when_to_use`` param description).
    HandlerRefError
        Handler is a closure, lambda, partial, or non-coroutine
        function. Subclass of :class:`ValueError`.
    HandlerSignatureError
        The natural key is already registered with
        ``source_kind="composite"``. Cross-kind re-registration is
        rejected at lookup time so a dispatch-time :exc:`TypeError`
        cannot surface from an inconsistent persisted row. Subclass
        of :class:`ValueError`.

    Behavioural contract
    --------------------

    * **First call** for a given natural key -- inserts a new row,
      computes the embedding, populates every field including
      ``handler_ref`` derived from ``handler.__module__`` +
      ``handler.__qualname__``.
    * **Re-call with the same embedding text** (summary +
      description + custom_description + tags unchanged) -- skips
      the embedding compute, UPDATEs non-embedding fields when
      changed, advances ``updated_at``. The hash comparison is
      against the persisted row's text, not a stored column --
      ``endpoint_descriptor`` has no ``body_hash`` column in v0.2
      (deferred to a future migration if measurements show the
      re-compose cost matters at scale).
    * **Re-call with changed embedding text** -- recomputes the
      embedding, UPDATEs every field plus ``embedding``, advances
      ``updated_at``.
    * **source_kind always 'typed'**, ``tenant_id always None`` --
      typed registrations are built-in / global by construction.
    """
    _validate_op_id(op_id)
    _validate_safety_level(safety_level)
    _validate_hard_to_undo(op_id, hard_to_undo=hard_to_undo)
    _validate_effect(op_id, effect=effect)
    _validate_deletes(op_id, deletes=deletes)
    _validate_credential(op_id, credential=credential)
    _validate_yes_no_facts(
        op_id,
        changes_rights=changes_rights,
        caller_address=caller_address,
        cannot_be_undone=cannot_be_undone,
        runs_caller_code=runs_caller_code,
        turns_off_safeguard=turns_off_safeguard,
        interrupts_service=interrupts_service,
    )
    validate_level_reason(op_id, level_reason)
    when_to_use = _validate_when_to_use_pairing(group_key, when_to_use)
    _reject_composite_handler(handler)
    handler_ref = derive_handler_ref(handler)
    _assert_handler_ref_resolvable(
        handler_ref,
        op_id=op_id,
        product=product,
        version=version,
        impl_id=impl_id,
    )

    tags_list = list(tags) if tags is not None else []

    level, approval = _check_registration(
        op_id,
        parameter_schema=parameter_schema,
        safety_level=safety_level,
        requires_approval=requires_approval,
    )
    marks = _fit_marks(
        op_id,
        connector_id=f"{impl_id}-{version}",
        handler_ref=handler_ref,
        parameter_schema=parameter_schema,
        safety_level=safety_level,
        level=level,
        approval=approval,
        hard_to_undo=hard_to_undo,
        declared={
            "effect": effect,
            "credential": credential,
            "changes_rights": changes_rights,
            "caller_address": caller_address,
            "deletes": deletes,
            "cannot_be_undone": cannot_be_undone,
            "runs_caller_code": runs_caller_code,
            "turns_off_safeguard": turns_off_safeguard,
            "interrupts_service": interrupts_service,
        },
        level_reason=level_reason,
    )
    if _left_out_for_misfit(
        product=product,
        version=version,
        impl_id=impl_id,
        op_id=op_id,
        handler_ref=handler_ref,
        marks=marks,
    ):
        return
    record_declared_effect(
        connector_key(product, version, impl_id),
        op_id,
        effect,
        changes_rights=changes_rights,
        credential=credential,
    )

    if session is None:
        session = _CATALOG_SESSION.get()
    if session is not None:
        await _register_in_session(
            session,
            product=product,
            version=version,
            impl_id=impl_id,
            op_id=op_id,
            source_kind="typed",
            handler_ref=handler_ref,
            summary=summary,
            description=description,
            parameter_schema=parameter_schema,
            response_schema=response_schema,
            group_key=group_key,
            when_to_use=when_to_use,
            tags_list=tags_list,
            safety_level=level,
            requires_approval=approval,
            hard_to_undo=hard_to_undo,
            changes_rights=changes_rights,
            credential=credential,
            caller_address=caller_address,
            effect=effect,
            deletes=deletes,
            cannot_be_undone=cannot_be_undone,
            runs_caller_code=runs_caller_code,
            turns_off_safeguard=turns_off_safeguard,
            interrupts_service=interrupts_service,
            llm_instructions=llm_instructions,
            custom_description=custom_description,
            embedding_service=embedding_service,
            commit=False,
        )
        return

    sessionmaker = get_sessionmaker()
    async with sessionmaker() as owned_session:
        await _register_in_session(
            owned_session,
            product=product,
            version=version,
            impl_id=impl_id,
            op_id=op_id,
            source_kind="typed",
            handler_ref=handler_ref,
            summary=summary,
            description=description,
            parameter_schema=parameter_schema,
            response_schema=response_schema,
            group_key=group_key,
            when_to_use=when_to_use,
            tags_list=tags_list,
            safety_level=level,
            requires_approval=approval,
            hard_to_undo=hard_to_undo,
            changes_rights=changes_rights,
            credential=credential,
            caller_address=caller_address,
            effect=effect,
            deletes=deletes,
            cannot_be_undone=cannot_be_undone,
            runs_caller_code=runs_caller_code,
            turns_off_safeguard=turns_off_safeguard,
            interrupts_service=interrupts_service,
            llm_instructions=llm_instructions,
            custom_description=custom_description,
            embedding_service=embedding_service,
            commit=True,
        )


# Pre-existing G3.1-T4 #504 public-API helper; G0.9-T4a #731 mirrors the
# typed-helper change (``when_to_use`` kwarg + docstring section + one
# pairing-validator call). Refactor is the same scope-deferred call as
# :func:`register_typed_operation` above. code-quality-allow: pre-G0.9 length
async def register_composite_operation(
    *,
    product: str,
    version: str,
    impl_id: str,
    op_id: str,
    handler: CompositeOpHandler,
    summary: str,
    description: str,
    parameter_schema: dict[str, Any],
    when_to_use: str | None,
    response_schema: dict[str, Any] | None = None,
    group_key: str | None = None,
    tags: list[str] | None = None,
    safety_level: Literal["safe", "caution", "dangerous", "destructive"] = "dangerous",
    requires_approval: bool = True,
    hard_to_undo: Literal["deletes", "stops", "overwrites"] | None = None,
    changes_rights: bool | None = None,
    credential: Literal["none", "read", "mint", "write", "use"] | None = None,
    caller_address: bool | None = None,
    effect: Literal["read", "change"] | None = None,
    deletes: bool | None = None,
    cannot_be_undone: bool | None = None,
    runs_caller_code: bool | None = None,
    turns_off_safeguard: bool | None = None,
    interrupts_service: bool | None = None,
    level_reason: str | None = None,
    llm_instructions: dict[str, Any] | None = None,
    custom_description: str | None = None,
    session: AsyncSession | None = None,
    embedding_service: EmbeddingService | None = None,
) -> None:
    """Upsert a composite operation into ``endpoint_descriptor``.

    Sibling of :func:`register_typed_operation`. The two helpers share
    one private upsert path (:func:`_register_in_session`) -- they
    differ in (a) the column they write to ``source_kind`` (this one
    writes ``"composite"``), (b) the handler-signature contract they
    enforce (this one rejects handlers that declare neither
    ``dispatch_child`` nor ``connector``), and (c) the policy defaults
    (this one defaults
    ``safety_level="dangerous"`` and ``requires_approval=True``).

    Parameters
    ----------
    product, version, impl_id, op_id
        Natural-key coordinates. Same shape as
        :func:`register_typed_operation`. ``op_id`` is the dotted
        identifier composites are surfaced under -- by convention
        ``"<product>.composite.<verb>.<noun>"`` (e.g.
        ``"gh.composite.repo_create"``); the dispatcher treats it
        as opaque.
    handler
        The async callable the dispatcher routes the composite to.
        Must be a module-level function or bound method (closure /
        lambda / :class:`functools.partial` rejected via
        :func:`derive_handler_ref`'s contract -- shared with the typed
        helper). The handler MUST accept a ``dispatch_child`` and/or a
        ``connector`` parameter; the dispatcher's composite branch
        (:func:`~meho_backplane.operations._branches.dispatch_composite`)
        passes the
        :class:`~meho_backplane.operations.composite.DispatchChild`
        callable and/or the resolved connector instance in by keyword,
        matching whichever the handler declares (#2251). A handler
        declaring neither has no way to reach a sub-op and raises
        :class:`HandlerSignatureError` at registration time -- not
        first dispatch -- so the failure surfaces in lifespan.
    summary, description, parameter_schema, response_schema, group_key, when_to_use, tags
        Identical to :func:`register_typed_operation`.
    when_to_use
        Identical to :func:`register_typed_operation` -- **required**
        kwarg (no default, since G0.9-T4a #731), paired with
        ``group_key`` (set both or pass both as ``None``).
    safety_level
        Defaults to ``"dangerous"`` (vs. typed's ``"safe"`` default).
        Composites typically orchestrate write ops -- VM lifecycle,
        cluster patching, host evacuation -- and the safe-by-default
        for the operator is the assume-dangerous posture. Per-op
        overrides at the call site for read-only composites
        (``gh.composite.repo_view``,
        ``gh.composite.pr_status_summary``).
    requires_approval
        Defaults to ``True`` (vs. typed's ``False`` default). Same
        rationale: composites' blast radius is larger by construction
        (one composite call ⇒ N sub-ops dispatched), so the policy
        gate's approval-queue path is the right default. Read-only
        composites override at the call site.
    hard_to_undo, changes_rights, credential, caller_address, effect, deletes
        Identical to :func:`register_typed_operation`.
    cannot_be_undone, runs_caller_code, turns_off_safeguard, interrupts_service
        Identical to :func:`register_typed_operation`.
    level_reason
        Identical to :func:`register_typed_operation`.
    llm_instructions, custom_description, session, embedding_service
        Identical to :func:`register_typed_operation`.

    Returns
    -------
    None
        Fire-and-forget at the call site. The dispatcher reads the
        table directly.

    Raises
    ------
    TypeError
        ``when_to_use`` omitted entirely (signature-level required
        kwarg from G0.9-T4a #731).
    ValueError
        ``op_id`` empty / whitespace, ``safety_level`` not in the
        bounded enum, ``hard_to_undo`` or ``effect`` an unknown word, or the
        ``group_key`` / ``when_to_use`` pairing
        contract is violated (see :func:`register_typed_operation`).
    HandlerSignatureError
        Handler accepts neither a ``dispatch_child`` nor a
        ``connector`` parameter, **or** the natural key is already
        registered with
        ``source_kind="typed"`` -- cross-kind re-registration is
        rejected at lookup time so a dispatch-time :exc:`TypeError`
        cannot surface from an inconsistent persisted row. Subclass
        of :class:`ValueError`.
    HandlerRefError
        Handler is a closure, lambda, partial, or non-coroutine
        function (inherited from
        :func:`derive_handler_ref`'s contract). Subclass of
        :class:`ValueError`.

    Behavioural contract
    --------------------

    Identical to :func:`register_typed_operation`'s contract -- the
    private upsert path is the same code -- with two differences:

    * The persisted row carries ``source_kind="composite"``, which
      routes the dispatcher to its composite branch at dispatch time
      (the branch that builds a :class:`DispatchChild` callable and
      passes it as ``dispatch_child=`` to the handler).
    * The signature-validation step runs
      :func:`validate_composite_handler_signature` instead of
      :func:`_reject_composite_handler`, so the cross-rejection is
      symmetric.

    The composite handler's ``dispatch_child`` calls land in the
    audit table as recursive child rows linked to the parent
    composite's audit row via ``audit_log.parent_audit_id`` (the
    G0.6-T7 #398 contract); the per-task ``composite_depth_var``
    contextvar enforces the recursion cap
    (:attr:`Settings.composite_max_depth`, default 8).
    """
    _validate_op_id(op_id)
    _validate_safety_level(safety_level)
    _validate_hard_to_undo(op_id, hard_to_undo=hard_to_undo)
    _validate_effect(op_id, effect=effect)
    _validate_deletes(op_id, deletes=deletes)
    _validate_credential(op_id, credential=credential)
    _validate_yes_no_facts(
        op_id,
        changes_rights=changes_rights,
        caller_address=caller_address,
        cannot_be_undone=cannot_be_undone,
        runs_caller_code=runs_caller_code,
        turns_off_safeguard=turns_off_safeguard,
        interrupts_service=interrupts_service,
    )
    validate_level_reason(op_id, level_reason)
    when_to_use = _validate_when_to_use_pairing(group_key, when_to_use)
    validate_composite_handler_signature(handler)
    handler_ref = derive_handler_ref(handler)
    _assert_handler_ref_resolvable(
        handler_ref,
        op_id=op_id,
        product=product,
        version=version,
        impl_id=impl_id,
    )

    tags_list = list(tags) if tags is not None else []

    level, approval = _check_registration(
        op_id,
        parameter_schema=parameter_schema,
        safety_level=safety_level,
        requires_approval=requires_approval,
    )
    marks = _fit_marks(
        op_id,
        connector_id=f"{impl_id}-{version}",
        handler_ref=handler_ref,
        parameter_schema=parameter_schema,
        safety_level=safety_level,
        level=level,
        approval=approval,
        hard_to_undo=hard_to_undo,
        declared={
            "effect": effect,
            "credential": credential,
            "changes_rights": changes_rights,
            "caller_address": caller_address,
            "deletes": deletes,
            "cannot_be_undone": cannot_be_undone,
            "runs_caller_code": runs_caller_code,
            "turns_off_safeguard": turns_off_safeguard,
            "interrupts_service": interrupts_service,
        },
        level_reason=level_reason,
    )
    if _left_out_for_misfit(
        product=product,
        version=version,
        impl_id=impl_id,
        op_id=op_id,
        handler_ref=handler_ref,
        marks=marks,
    ):
        return
    record_declared_effect(
        connector_key(product, version, impl_id),
        op_id,
        effect,
        changes_rights=changes_rights,
        credential=credential,
    )

    if session is None:
        session = _CATALOG_SESSION.get()
    if session is not None:
        await _register_in_session(
            session,
            product=product,
            version=version,
            impl_id=impl_id,
            op_id=op_id,
            source_kind="composite",
            handler_ref=handler_ref,
            summary=summary,
            description=description,
            parameter_schema=parameter_schema,
            response_schema=response_schema,
            group_key=group_key,
            when_to_use=when_to_use,
            tags_list=tags_list,
            safety_level=level,
            requires_approval=approval,
            hard_to_undo=hard_to_undo,
            changes_rights=changes_rights,
            credential=credential,
            caller_address=caller_address,
            effect=effect,
            deletes=deletes,
            cannot_be_undone=cannot_be_undone,
            runs_caller_code=runs_caller_code,
            turns_off_safeguard=turns_off_safeguard,
            interrupts_service=interrupts_service,
            llm_instructions=llm_instructions,
            custom_description=custom_description,
            embedding_service=embedding_service,
            commit=False,
        )
        return

    sessionmaker = get_sessionmaker()
    async with sessionmaker() as owned_session:
        await _register_in_session(
            owned_session,
            product=product,
            version=version,
            impl_id=impl_id,
            op_id=op_id,
            source_kind="composite",
            handler_ref=handler_ref,
            summary=summary,
            description=description,
            parameter_schema=parameter_schema,
            response_schema=response_schema,
            group_key=group_key,
            when_to_use=when_to_use,
            tags_list=tags_list,
            safety_level=level,
            requires_approval=approval,
            hard_to_undo=hard_to_undo,
            changes_rights=changes_rights,
            credential=credential,
            caller_address=caller_address,
            effect=effect,
            deletes=deletes,
            cannot_be_undone=cannot_be_undone,
            runs_caller_code=runs_caller_code,
            turns_off_safeguard=turns_off_safeguard,
            interrupts_service=interrupts_service,
            llm_instructions=llm_instructions,
            custom_description=custom_description,
            embedding_service=embedding_service,
            commit=True,
        )


# Pre-existing G0.6-T4 #395 shared upsert path (typed + composite branches
# converge here); G0.9-T4a #731 threads one ``when_to_use`` kwarg into the
# group-resolve call. Refactor of the first-register / skip-re-embed /
# re-embed branches into helpers is a separate Task.
# code-quality-allow: pre-G0.9 function length
async def _register_in_session(
    session: AsyncSession,
    *,
    product: str,
    version: str,
    impl_id: str,
    op_id: str,
    source_kind: Literal["typed", "composite"],
    handler_ref: str,
    summary: str,
    description: str,
    parameter_schema: dict[str, Any],
    response_schema: dict[str, Any] | None,
    group_key: str | None,
    when_to_use: str | None,
    tags_list: list[str],
    safety_level: str,
    requires_approval: bool,
    hard_to_undo: str | None,
    changes_rights: bool | None,
    credential: str | None,
    caller_address: bool | None,
    effect: str | None,
    deletes: bool | None,
    cannot_be_undone: bool | None,
    runs_caller_code: bool | None,
    turns_off_safeguard: bool | None,
    interrupts_service: bool | None,
    llm_instructions: dict[str, Any] | None,
    custom_description: str | None,
    embedding_service: EmbeddingService | None,
    commit: bool,
) -> None:
    """Inner implementation -- run the upsert logic against *session*.

    Split out so the public :func:`register_typed_operation` and
    :func:`register_composite_operation` share the upsert path
    without duplicating it; ``source_kind`` is the only column whose
    value depends on which entry point the caller used (the helpers'
    public surfaces differ in what they validate, not in what they
    write -- the shared upsert is the right factoring). The ``commit``
    flag controls whether to issue the final commit; flush always runs
    so ORM-side defaults (``id``, ``created_at``, ``updated_at``) are
    populated even when the caller defers the commit.
    """
    # The checks that read no stored row ran before (:func:`_check_registration`);
    # *safety_level* and *requires_approval* are their result.
    note_code_safety_level(
        product=product, version=version, impl_id=impl_id, op_id=op_id, safety_level=safety_level
    )

    log = structlog.get_logger()
    now = datetime.now(UTC)
    # #5037: the connector package whose folder holds the handler, or None
    # for a built-in op. Written on every path, so the row always names
    # the code that wrote it last.
    owner_package = connector_package_of(handler_ref)

    # Compose the embedding text + hash from the incoming args; the
    # same composer applies to the persisted row's text below for
    # the change-detection comparison.
    incoming_text = build_embedding_text(
        summary=summary,
        description=description,
        custom_description=custom_description,
        tags=tags_list,
    )
    incoming_hash = compute_embedding_text_hash(incoming_text)

    # Resolve / create the group up-front so the descriptor INSERT/
    # UPDATE has the FK target id ready. ``group_key=None`` leaves
    # ``group_id`` NULL -- an ungrouped op is dispatchable; the
    # admin UI can group it later.
    group_id: uuid.UUID | None = None
    if group_key is not None:
        # Pairing was validated at the public-helper boundary
        # (:func:`_validate_when_to_use_pairing`); ``when_to_use`` is a
        # non-empty string here. The runtime ``assert`` documents the
        # contract for ``mypy`` (which can't narrow the kwarg type from
        # the upstream validator) without re-raising.
        assert when_to_use is not None
        group_id = await _resolve_or_create_group(
            session,
            product=product,
            version=version,
            impl_id=impl_id,
            group_key=group_key,
            when_to_use=when_to_use,
            now=now,
        )

    # Natural-key lookup. ``tenant_id IS NULL`` because typed
    # registrations are built-in / global by construction.
    result = await session.execute(
        select(EndpointDescriptor).where(
            EndpointDescriptor.tenant_id.is_(None),
            EndpointDescriptor.product == product,
            EndpointDescriptor.version == version,
            EndpointDescriptor.impl_id == impl_id,
            EndpointDescriptor.op_id == op_id,
        )
    )
    existing = result.scalar_one_or_none()

    if existing is not None:
        # Cross-kind re-registration is a programmer error. The natural
        # key ``(tenant_id, product, version, impl_id, op_id)`` does not
        # include ``source_kind``, so without this guard a typed op
        # could be silently re-registered as composite (or vice versa)
        # by an unrelated connector init path -- the row would update
        # everything except ``source_kind``, then at first dispatch
        # the dispatcher would route to the wrong branch and the
        # handler would crash with a :exc:`TypeError` (missing
        # ``dispatch_child`` kwarg, or unexpected one). Fail fast at
        # registration time with the handler's dotted path so the
        # operator can locate the misroute in lifespan logs rather
        # than under request load. Matches the fail-fast posture of
        # :class:`HandlerSignatureError`'s existing cross-rejection
        # checks (typed-handler-in-composite-helper and the inverse).
        if existing.source_kind != source_kind:
            raise HandlerSignatureError(
                "cross-kind re-registration is not supported: "
                f"op (product={product!r}, version={version!r}, "
                f"impl_id={impl_id!r}, op_id={op_id!r}) is already "
                f"registered with source_kind={existing.source_kind!r}; "
                f"refusing to overwrite with source_kind={source_kind!r} "
                f"(handler_ref={handler_ref!r}). If this is intentional, "
                "delete the existing endpoint_descriptor row first."
            )

        # #5321: a field an admin edited keeps the admin's value. The code
        # value no longer reaches the row, and the embedding text below uses
        # the admin's description, so search finds the op by it.
        admin_edited = existing.admin_edited_fields or []
        if "custom_description" in admin_edited:
            custom_description = existing.custom_description
        if "llm_instructions" in admin_edited:
            llm_instructions = existing.llm_instructions
        incoming_text = build_embedding_text(
            summary=summary,
            description=description,
            custom_description=custom_description,
            tags=tags_list,
        )
        incoming_hash = compute_embedding_text_hash(incoming_text)

        # A built-in network check stored with the old caller-address values
        # goes back to its new values before the raise-only update below.
        restore_built_in_check_defaults(
            existing,
            parameter_schema=parameter_schema,
            safety_level=safety_level,
            requires_approval=requires_approval,
        )
        # The facts of what a call does follow the code on every start, also
        # when a later release takes one away: hard_to_undo, changes_rights,
        # credential, caller_address, effect, deletes, cannot_be_undone,
        # runs_caller_code, turns_off_safeguard and interrupts_service.
        # Nothing else writes them.
        existing.hard_to_undo = hard_to_undo
        existing.changes_rights = changes_rights
        existing.credential = credential
        existing.caller_address = caller_address
        existing.effect = effect
        existing.deletes = deletes
        existing.cannot_be_undone = cannot_be_undone
        existing.runs_caller_code = runs_caller_code
        existing.turns_off_safeguard = turns_off_safeguard
        existing.interrupts_service = interrupts_service

        existing_text = build_embedding_text(
            summary=existing.summary or "",
            description=existing.description or "",
            custom_description=existing.custom_description,
            tags=existing.tags,
        )
        existing_hash = compute_embedding_text_hash(existing_text)

        if existing_hash == incoming_hash:
            # Skip-re-embed path: embedding text unchanged. UPDATE
            # the non-embedding fields when they differ (cheap), keep
            # the existing embedding intact, advance ``updated_at``.
            # ``summary`` / ``description`` / ``custom_description``
            # are deliberately NOT touched here -- their equality is
            # exactly what the hash match proved. ``tags`` is written:
            # the search text leaves out ``no-trace-body``, so the hash
            # match does not prove the stored tags are the declared ones.
            existing.tags = tags_list
            existing.handler_ref = handler_ref
            existing.owner_package = owner_package
            existing.parameter_schema = parameter_schema
            existing.response_schema = response_schema
            existing.llm_instructions = llm_instructions
            _raise_saved_settings(
                existing, safety_level=safety_level, requires_approval=requires_approval
            )
            existing.group_id = group_id
            existing.updated_at = now
            await session.flush()
            if commit:
                await session.commit()
            log.info(
                "operation_registered",
                source_kind=source_kind,
                action="skip_reembed",
                product=product,
                version=version,
                impl_id=impl_id,
                op_id=op_id,
            )
            return

        # Re-embed path: existing row, embedding text changed.
        embedding = await encode_endpoint_text(
            incoming_text,
            service=embedding_service,
        )
        existing.handler_ref = handler_ref
        existing.owner_package = owner_package
        existing.summary = summary
        existing.description = description
        existing.custom_description = custom_description
        existing.tags = tags_list
        existing.parameter_schema = parameter_schema
        existing.response_schema = response_schema
        existing.llm_instructions = llm_instructions
        _raise_saved_settings(
            existing, safety_level=safety_level, requires_approval=requires_approval
        )
        existing.group_id = group_id
        existing.embedding = embedding
        existing.updated_at = now
        await session.flush()
        if commit:
            await session.commit()
        log.info(
            "operation_registered",
            source_kind=source_kind,
            action="reembed",
            product=product,
            version=version,
            impl_id=impl_id,
            op_id=op_id,
        )
        return

    # First-register path: brand-new row.
    embedding = await encode_endpoint_text(
        incoming_text,
        service=embedding_service,
    )
    descriptor = EndpointDescriptor(
        id=uuid.uuid4(),
        tenant_id=None,
        product=product,
        version=version,
        impl_id=impl_id,
        op_id=op_id,
        source_kind=source_kind,
        method=None,
        path=None,
        handler_ref=handler_ref,
        summary=summary,
        description=description,
        group_id=group_id,
        tags=tags_list,
        parameter_schema=parameter_schema,
        response_schema=response_schema,
        llm_instructions=llm_instructions,
        safety_level=safety_level,
        requires_approval=requires_approval,
        hard_to_undo=hard_to_undo,
        changes_rights=changes_rights,
        credential=credential,
        caller_address=caller_address,
        effect=effect,
        deletes=deletes,
        cannot_be_undone=cannot_be_undone,
        runs_caller_code=runs_caller_code,
        turns_off_safeguard=turns_off_safeguard,
        interrupts_service=interrupts_service,
        is_enabled=True,
        embedding=embedding,
        custom_description=custom_description,
        custom_notes=None,
        owner_package=owner_package,
        created_at=now,
        updated_at=now,
    )
    session.add(descriptor)
    await session.flush()
    if commit:
        await session.commit()
    log.info(
        "operation_registered",
        source_kind=source_kind,
        action="insert",
        product=product,
        version=version,
        impl_id=impl_id,
        op_id=op_id,
    )
