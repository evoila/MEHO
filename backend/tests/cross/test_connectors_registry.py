# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Tests for the connector registry (G0.2-T2).

Coverage matrix (per Task #241 acceptance criteria):

* ``register_connector`` + ``get_connector`` + ``all_connectors`` are
  importable from ``meho_backplane.connectors``.
* Round-trip: register a class, get it back.
* Duplicate registration raises :exc:`RuntimeError` with a clear message.
* ``get_connector`` returns ``None`` for an unknown product.
* ``_eager_import_connectors`` walks ``connectors/`` subpackages and
  imports each one — verified with a fake subpackage injected via
  ``sys.modules`` + monkeypatched ``pkgutil.iter_modules``.
* Lifespan calls ``_eager_import_connectors`` — verified by patching
  the function and exercising the FastAPI ``TestClient`` startup.
"""

from __future__ import annotations

import types
from collections.abc import AsyncIterator, Iterator
from contextlib import asynccontextmanager
from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from meho_backplane.connectors import (
    Connector,
    FingerprintResult,
    OperationResult,
    ProbeResult,
    all_connectors,
    get_connector,
    register_connector,
)
from meho_backplane.connectors.registry import (
    _eager_import_connectors,
    clear_registry,
)

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


class _FakeConnector(Connector):
    """Minimal concrete connector for registry tests."""

    product = "fake"

    async def fingerprint(self, target: Any, operator: Any = None) -> FingerprintResult:  # type: ignore[override]
        raise NotImplementedError

    async def probe(self, target: Any) -> ProbeResult:  # type: ignore[override]
        raise NotImplementedError

    async def execute(self, target: Any, op_id: str, params: dict[str, Any]) -> OperationResult:  # type: ignore[override]
        raise NotImplementedError


class _AnotherFakeConnector(Connector):
    product = "another"

    async def fingerprint(self, target: Any, operator: Any = None) -> FingerprintResult:  # type: ignore[override]
        raise NotImplementedError

    async def probe(self, target: Any) -> ProbeResult:  # type: ignore[override]
        raise NotImplementedError

    async def execute(self, target: Any, op_id: str, params: dict[str, Any]) -> OperationResult:  # type: ignore[override]
        raise NotImplementedError


@pytest.fixture(autouse=True)
def _clean_registry() -> Iterator[None]:
    """Isolate each test: clear the registry before and after."""
    clear_registry()
    yield
    clear_registry()


# ---------------------------------------------------------------------------
# Public API importability
# ---------------------------------------------------------------------------


def test_registry_functions_importable_from_package_root() -> None:
    assert register_connector is not None
    assert get_connector is not None
    assert all_connectors is not None


# ---------------------------------------------------------------------------
# register_connector / get_connector round-trip
# ---------------------------------------------------------------------------


def test_register_then_get_returns_class() -> None:
    register_connector("vsphere", _FakeConnector)
    assert get_connector("vsphere") is _FakeConnector


def test_get_unknown_product_returns_none() -> None:
    assert get_connector("does-not-exist") is None


def test_all_connectors_reflects_registered() -> None:
    register_connector("vsphere", _FakeConnector)
    register_connector("another", _AnotherFakeConnector)
    snapshot = all_connectors()
    assert snapshot == {"vsphere": _FakeConnector, "another": _AnotherFakeConnector}


def test_all_connectors_returns_copy() -> None:
    register_connector("vsphere", _FakeConnector)
    snapshot = all_connectors()
    snapshot["injected"] = _FakeConnector  # type: ignore[assignment]
    assert "injected" not in all_connectors()


# ---------------------------------------------------------------------------
# Duplicate registration
# ---------------------------------------------------------------------------


def test_duplicate_registration_raises_runtime_error() -> None:
    register_connector("vsphere", _FakeConnector)
    with pytest.raises(RuntimeError, match="connector already registered"):
        register_connector("vsphere", _AnotherFakeConnector)


def test_duplicate_registration_error_message_names_both_classes() -> None:
    register_connector("vsphere", _FakeConnector)
    with pytest.raises(RuntimeError) as exc_info:
        register_connector("vsphere", _AnotherFakeConnector)
    msg = str(exc_info.value)
    assert "_FakeConnector" in msg
    assert "_AnotherFakeConnector" in msg
    assert "vsphere" in msg


def test_non_connector_class_raises_type_error() -> None:
    class NotAConnector:
        pass

    with pytest.raises(TypeError, match="must subclass Connector"):
        register_connector("vsphere", NotAConnector)  # type: ignore[arg-type]


def test_non_class_raises_type_error() -> None:
    with pytest.raises(TypeError, match="must subclass Connector"):
        register_connector("vsphere", "not-a-class")  # type: ignore[arg-type]


# ---------------------------------------------------------------------------
# register_connector logs connector_registered
# ---------------------------------------------------------------------------


def test_register_connector_emits_structlog_event(capfd: pytest.CaptureFixture[str]) -> None:
    """registration emits a connector_registered log line."""
    from meho_backplane.logging import configure_logging

    configure_logging()
    register_connector("vsphere", _FakeConnector)
    out, _ = capfd.readouterr()
    assert "connector_registered" in out
    assert "vsphere" in out


# ---------------------------------------------------------------------------
# _eager_import_connectors — fake subpackage fixture
# ---------------------------------------------------------------------------


def test_eager_import_walks_subpackages_and_imports_them() -> None:
    """_eager_import_connectors discovers subpackages and imports each one.

    A fake subpackage is injected into sys.modules before the call; the
    fake module calls register_connector at "import time" (i.e. when
    importlib.import_module resolves it from sys.modules). We monkeypatch
    pkgutil.iter_modules to yield one fake subpackage entry so the walker
    discovers exactly the module we planted.
    """
    pkg_name = "meho_backplane.connectors.testprod"

    # Create a fake module that self-registers when loaded.
    fake_mod = types.ModuleType(pkg_name)

    def _fake_import(name: str) -> types.ModuleType:
        if name == pkg_name:
            # Simulate the register_connector side-effect.
            register_connector("testprod", _FakeConnector)
            return fake_mod
        import importlib as _imp

        return _imp.import_module(name)

    fake_iter = MagicMock(return_value=iter([("", "testprod", True)]))
    _import_target = "meho_backplane.connectors.registry.importlib.import_module"

    with (
        patch("meho_backplane.connectors.registry.pkgutil.iter_modules", fake_iter),
        patch(_import_target, side_effect=_fake_import),
    ):
        _eager_import_connectors()

    assert get_connector("testprod") is _FakeConnector


def test_eager_import_skips_non_packages() -> None:
    """_eager_import_connectors does not import plain modules (ispkg=False)."""
    fake_iter = MagicMock(
        return_value=iter(
            [
                ("", "schemas", False),
                ("", "base", False),
                ("", "registry", False),
            ]
        )
    )
    imported: list[str] = []

    def _track_import(name: str) -> types.ModuleType:
        imported.append(name)
        return types.ModuleType(name)

    _import_target = "meho_backplane.connectors.registry.importlib.import_module"

    with (
        patch("meho_backplane.connectors.registry.pkgutil.iter_modules", fake_iter),
        patch(_import_target, side_effect=_track_import),
    ):
        _eager_import_connectors()

    assert imported == []


def test_eager_import_orders_subpackages_by_name() -> None:
    """_eager_import_connectors imports subpackages in name-sorted order.

    Pins the determinism contract: regardless of the order
    ``pkgutil.iter_modules`` yields entries (filesystem order on POSIX
    is not guaranteed), :func:`_eager_import_connectors` must call
    ``importlib.import_module`` in name-sorted order so startup log
    lines are stable across hosts.
    """
    # Yield unsorted to prove the sort happens here, not at iter_modules.
    fake_iter = MagicMock(
        return_value=iter(
            [
                ("", "vsphere", True),
                ("", "bind9", True),
                ("", "vault", True),
            ]
        )
    )
    imported_order: list[str] = []

    def _track_import(name: str) -> types.ModuleType:
        imported_order.append(name)
        return types.ModuleType(name)

    _import_target = "meho_backplane.connectors.registry.importlib.import_module"

    with (
        patch("meho_backplane.connectors.registry.pkgutil.iter_modules", fake_iter),
        patch(_import_target, side_effect=_track_import),
    ):
        _eager_import_connectors()

    assert imported_order == [
        "meho_backplane.connectors.bind9",
        "meho_backplane.connectors.vault",
        "meho_backplane.connectors.vsphere",
    ]


def test_eager_import_no_subpackages_is_noop() -> None:
    """_eager_import_connectors handles empty connector directory gracefully."""
    fake_iter = MagicMock(return_value=iter([]))

    with patch("meho_backplane.connectors.registry.pkgutil.iter_modules", fake_iter):
        _eager_import_connectors()  # must not raise

    assert all_connectors() == {}


# ---------------------------------------------------------------------------
# Lifespan integration — _eager_import_connectors is called at startup
# ---------------------------------------------------------------------------


@asynccontextmanager
async def _no_catalog_write() -> AsyncIterator[None]:
    """Stand-in for the operation catalog write: no database, no rows."""
    yield


def test_lifespan_calls_eager_import_connectors() -> None:
    """Lifespan hook calls _eager_import_connectors at startup.

    Runs the lifespan generator directly with all heavy dependencies
    (logging, probes, engine) patched out so the test doesn't require
    env vars or a real database.
    """
    import asyncio

    from meho_backplane.main import lifespan

    called = []

    async def _run() -> None:
        with (
            patch("meho_backplane.main.configure_logging"),
            patch("meho_backplane.main.register_probe"),
            patch("meho_backplane.main.get_engine"),
            patch("meho_backplane.main.dispose_engine"),
            patch("meho_backplane.main.get_broadcast_client"),
            patch("meho_backplane.main.dispose_broadcast_client"),
            patch(
                "meho_backplane.main._eager_import_connectors", side_effect=lambda: called.append(1)
            ),
            patch("meho_backplane.main.operation_catalog_write", new=_no_catalog_write),
            patch("meho_backplane.main.eager_import_mcp_modules"),
            patch("meho_backplane.main._assert_mcp_resource_uri_configured"),
            patch("meho_backplane.main.get_embedding_service"),
            # The start step of the old policy rows needs a database; it stops the start on failure.
            patch("meho_backplane.main.convert_old_policy_rows"),
            # G5.2-T1 (#623) added a memory-expiry sweeper start to the
            # lifespan body; G9.3-T6 (#858) added a topology-history
            # retention sweeper; G11.2-T6 (#819) added a grant-expiry
            # sweeper; G11.3-T4 (#825) added an agent_run reaper. All
            # read ``get_settings`` to decide whether to start; patch
            # all flags off so this test (which doesn't pin env vars)
            # does not regress on the env-var lookup ``get_settings``
            # would otherwise hit.
            patch(
                "meho_backplane.main.get_settings",
                return_value=MagicMock(
                    # The start checks the install's Vault login mount.
                    vault_oidc_mount_path="jwt",
                    memory_expiry_enabled=False,
                    # Weekly knowledge upkeep (lessons/upkeep.py), default on:
                    # a bare MagicMock attribute is truthy, so pin it off.
                    knowledge_upkeep_enabled=False,
                    topology_history_prune_enabled=False,
                    grant_expiry_enabled=False,
                    # #2322 (G0.31 #2364) added an approval-TTL sweeper to
                    # the lifespan body, gated on APPROVAL_EXPIRY_ENABLED
                    # (default on). Pin it off here — a bare MagicMock
                    # returns a truthy attribute, so without this the gate
                    # reads True and the real start_approval_expiry_sweeper
                    # runs its loop, which hits get_settings() ->
                    # KeyError: 'KEYCLOAK_ISSUER_URL' (this test pins no env).
                    approval_expiry_enabled=False,
                    scheduler_enabled=False,
                    # Initiative #2416 (#2505) added the sensor check-runner,
                    # gated on SENSOR_RUNNER_ENABLED (default on). Pin it off —
                    # a bare MagicMock attribute is truthy, so without this the
                    # gate reads True and the real start_sensor_runner runs
                    # _runner_loop, which reads the MagicMock
                    # sensor_runner_tick_interval_seconds and blows up in
                    # asyncio.sleep.
                    sensor_runner_enabled=False,
                    agent_run_reaper_enabled=False,
                    event_drain_enabled=False,
                    # Initiative #2415 (#2501) added the gateway dead-man
                    # sweeper, gated on GATEWAY_DEADMAN_ENABLED (default on).
                    # Pin it off (a bare MagicMock attribute is truthy, so
                    # without this the gate reads True and the real
                    # start_gateway_deadman_sweeper runs _sweeper_loop, which
                    # hits the real get_settings() -> KeyError on
                    # KEYCLOAK_ISSUER_URL, since this test pins no env).
                    gateway_deadman_enabled=False,
                    # Initiative #2901 (#3193) added the un-reported-mint
                    # security-alarm sweeper, gated on
                    # GATEWAY_UNREPORTED_MINT_ENABLED (default on). Pin it off
                    # for the same reason as the dead-man flag above — a bare
                    # MagicMock attribute is truthy, so without this the gate
                    # reads True and the real
                    # start_gateway_unreported_mint_sweeper runs _sweeper_loop,
                    # which hits the real get_settings() -> KeyError on
                    # KEYCLOAK_ISSUER_URL (this test pins no env).
                    gateway_unreported_mint_enabled=False,
                    # #3079 async governed dispatch added an operation_run
                    # reaper to the lifespan, gated on
                    # OPERATION_RUN_REAPER_ENABLED (default on). Pin it off — a
                    # bare MagicMock attribute is truthy, so without this the
                    # gate reads True and the real start_operation_run_reaper is
                    # called, whose task-creation yield lets the unconditionally
                    # started topology refresh scheduler run one loop iteration,
                    # which hits the real get_settings() -> KeyError on
                    # KEYCLOAK_ISSUER_URL (this test pins no env).
                    operation_run_reaper_enabled=False,
                    # #3212 flight recorder added a trace-retention reaper to
                    # the lifespan, gated on FLIGHT_RECORDER_REAPER_ENABLED
                    # (default on). Pin it off — a bare MagicMock attribute is
                    # truthy, so without this the gate reads True and the real
                    # start_flight_recorder_reaper runs _reap_loop, which hits
                    # the real get_settings() -> KeyError on KEYCLOAK_ISSUER_URL
                    # (this test pins no env).
                    flight_recorder_reaper_enabled=False,
                    # S19 #307 added the audit raw-payload age-off reaper to
                    # the lifespan, gated on RAW_PAYLOAD_PRUNE_ENABLED (default
                    # on). Pin it off — a bare MagicMock attribute is truthy, so
                    # without this the gate reads True and the real
                    # start_audit_raw_payload_reaper is called, whose
                    # task-creation yield lets the unconditionally started
                    # topology refresh scheduler run one loop iteration, which
                    # hits the real get_settings() -> KeyError on
                    # KEYCLOAK_ISSUER_URL (this test pins no env).
                    raw_payload_prune_enabled=False,
                    # #3734 request usage prune starts when retention is set
                    # (not None). A bare MagicMock attribute is not None, so
                    # pin it to None (collection off) for the same reason.
                    request_usage_retention_days=None,
                ),
            ),
            patch("meho_backplane.main.start_memory_expiry_sweeper"),
            patch("meho_backplane.main.stop_memory_expiry_sweeper", new=AsyncMock()),
            patch("meho_backplane.main.start_topology_history_retention_sweeper"),
            patch(
                "meho_backplane.main.stop_topology_history_retention_sweeper",
                new=AsyncMock(),
            ),
            patch("meho_backplane.main.start_grant_expiry_sweeper"),
            patch("meho_backplane.main.stop_grant_expiry_sweeper", new=AsyncMock()),
            # G11.3-T2 (#823) scheduler + G11.3-T4 (#825) agent_run-reaper
            # + G11.3-T3 (#824) event-drain + #2322 approval-expiry patches
            # combined via ``patch.multiple`` to stay under CPython's "too
            # many statically nested blocks" limit (20) the parenthesised
            # ``with`` form imposes.
            # G3.11-T10 #1253 added validate_catalog_registry_coverage
            # to the lifespan after load_catalog. With _eager_import_connectors
            # mocked out the registry is empty by construction, so patch
            # load_catalog + the validator into the same patch.multiple
            # block (avoids tripping CPython's 20-statically-nested-block
            # limit the parenthesised ``with`` form imposes).
            patch.multiple(
                "meho_backplane.main",
                start_scheduler=MagicMock(),
                stop_scheduler=AsyncMock(),
                start_knowledge_upkeep=MagicMock(),
                stop_knowledge_upkeep=AsyncMock(),
                # #2505 — sensor check-runner. Defensive patch (the gate above
                # is pinned off) so a future default flip can't smuggle the
                # real runner (and its get_settings() tick read) back in.
                start_sensor_runner=MagicMock(),
                stop_sensor_runner=AsyncMock(),
                # #2547 broadcast-announcement retention sweeper. Defensive
                # patch (gated on broadcast_announcement_prune_enabled) so the
                # real sweeper never starts its get_settings() tick read and
                # KeyErrors on KEYCLOAK_ISSUER_URL in this env-free lifespan test.
                start_announcement_retention_sweeper=MagicMock(),
                stop_announcement_retention_sweeper=AsyncMock(),
                # #2756 per-tick evidence retention sweeper (same #2547 mould,
                # gated on checks_evidence_prune_enabled). Same defensive patch
                # so the real sweeper never starts its get_settings() tick read
                # and KeyErrors on KEYCLOAK_ISSUER_URL in this env-free test.
                start_evidence_retention_sweeper=MagicMock(),
                stop_evidence_retention_sweeper=AsyncMock(),
                start_agent_run_reaper=MagicMock(),
                stop_agent_run_reaper=AsyncMock(),
                start_event_drain=MagicMock(),
                stop_event_drain=AsyncMock(),
                # #2322 — defensive: the gate above is pinned off so these
                # never run, but patch them so a future default flip can't
                # smuggle the real sweeper (and its get_settings() env read)
                # back into this env-free test.
                start_approval_expiry_sweeper=MagicMock(),
                stop_approval_expiry_sweeper=AsyncMock(),
                # #2501 gateway dead-man sweeper — same defensive patch.
                start_gateway_deadman_sweeper=MagicMock(),
                stop_gateway_deadman_sweeper=AsyncMock(),
                # #3193 gateway un-reported-mint security-alarm sweeper — same
                # defensive patch (the gate above is pinned off) so a future
                # default flip can't smuggle the real sweeper (and its
                # get_settings() tick read) back into this env-free test.
                start_gateway_unreported_mint_sweeper=MagicMock(),
                stop_gateway_unreported_mint_sweeper=AsyncMock(),
                # #3079 async governed dispatch operation_run reaper — same
                # defensive patch (the gate above is pinned off) so a future
                # default flip can't smuggle the real reaper (and the topology
                # scheduler yield it triggers) back into this env-free test.
                start_operation_run_reaper=MagicMock(),
                stop_operation_run_reaper=AsyncMock(),
                # S19 #307 audit raw-payload age-off reaper — same defensive
                # patch (the gate above is pinned off) so a future default flip
                # can't smuggle the real reaper (and the topology scheduler
                # yield its task creation triggers) back into this env-free test.
                start_audit_raw_payload_reaper=MagicMock(),
                stop_audit_raw_payload_reaper=AsyncMock(),
                # #4901 agent session store cleanup -- on by default, so the
                # real loop (and the topology scheduler yield its task
                # creation triggers) must stay out of this env-free test.
                start_session_store_cleanup=MagicMock(),
                stop_session_store_cleanup=AsyncMock(),
                # #6214 passkey touch clean-up: on by default, keep it out too.
                start_presence_challenge_cleanup=MagicMock(),
                stop_presence_challenge_cleanup=AsyncMock(),
                start_stored_answer_retention=MagicMock(),
                stop_stored_answer_retention=AsyncMock(),
                load_catalog=MagicMock(),
                validate_catalog_registry_coverage=MagicMock(),
                stamp_catalog_profiled_connectors=AsyncMock(),
                restore_ingested_profiled_connectors=AsyncMock(),
                # #3640 result-read pool sizing reads real settings fields;
                # keep it out of this env-free test.
                configure_result_read_admission=MagicMock(),
                shutdown_result_read_admission=MagicMock(),
            ),
        ):
            # Manually step through the lifespan async generator.
            gen = lifespan(None)  # type: ignore[arg-type]
            await gen.__aenter__()
            await gen.__aexit__(None, None, None)

    asyncio.run(_run())
    assert called == [1], "_eager_import_connectors must be called exactly once in lifespan"


def test_lifespan_runs_broadcast_dispose_even_when_engine_dispose_fails() -> None:
    """Lifespan shutdown runs every disposer even if an earlier one raises.

    asyncpg pool teardown under FastAPI lifespan exit has a documented
    loop-attached failure surface — a raise in ``dispose_engine`` must
    not short-circuit ``dispose_broadcast_client`` and leak the redis
    connection pool. The per-disposer try/except in
    :mod:`~meho_backplane.main` is the load-bearing fix this test pins.
    """
    import asyncio

    from meho_backplane.main import lifespan

    async def _run() -> None:
        broadcast_disposed = AsyncMock()
        with (
            patch("meho_backplane.main.configure_logging"),
            patch("meho_backplane.main.register_probe"),
            patch("meho_backplane.main.get_engine"),
            patch(
                "meho_backplane.main.dispose_engine",
                new=AsyncMock(side_effect=RuntimeError("engine dispose boom")),
            ),
            patch("meho_backplane.main.get_broadcast_client"),
            patch(
                "meho_backplane.main.dispose_broadcast_client",
                new=broadcast_disposed,
            ),
            patch("meho_backplane.main._eager_import_connectors"),
            patch("meho_backplane.main.operation_catalog_write", new=_no_catalog_write),
            patch("meho_backplane.main.eager_import_mcp_modules"),
            patch("meho_backplane.main._assert_mcp_resource_uri_configured"),
            patch("meho_backplane.main.get_embedding_service"),
            # The start step of the old policy rows needs a database; it stops the start on failure.
            patch("meho_backplane.main.convert_old_policy_rows"),
            # G5.2-T1 (#623) + G9.3-T6 (#858) + G11.2-T6 (#819) +
            # G11.3-T4 (#825) — same lifespan-task patches as the
            # sibling test. All background-task flags are pinned off
            # so this dispose-error test exercises only the disposer
            # ordering, not the start-task race.
            patch(
                "meho_backplane.main.get_settings",
                return_value=MagicMock(
                    # The start checks the install's Vault login mount.
                    vault_oidc_mount_path="jwt",
                    memory_expiry_enabled=False,
                    # Weekly knowledge upkeep (lessons/upkeep.py), default on:
                    # a bare MagicMock attribute is truthy, so pin it off.
                    knowledge_upkeep_enabled=False,
                    topology_history_prune_enabled=False,
                    grant_expiry_enabled=False,
                    # #2322 — pin the approval-TTL sweeper off; see the
                    # sibling lifespan test for why a bare MagicMock
                    # attribute (truthy) would otherwise start the real
                    # sweeper and KeyError on KEYCLOAK_ISSUER_URL.
                    approval_expiry_enabled=False,
                    scheduler_enabled=False,
                    # #2505 sensor check-runner — pin off; a bare MagicMock
                    # attribute is truthy, which would start the real runner
                    # (its _runner_loop reads the MagicMock tick interval and
                    # blows up in asyncio.sleep). Same shape as the sibling.
                    sensor_runner_enabled=False,
                    agent_run_reaper_enabled=False,
                    event_drain_enabled=False,
                    # #2501 gateway dead-man sweeper — pin off; a bare
                    # MagicMock attribute is truthy, which would start the
                    # real sweeper and KeyError on KEYCLOAK_ISSUER_URL (this
                    # env-free test pins no env). Same shape as the sibling.
                    gateway_deadman_enabled=False,
                    # #3079 async governed dispatch operation_run reaper — pin
                    # off; a bare MagicMock attribute is truthy, which would
                    # start the real reaper whose task-creation yield lets the
                    # unconditional topology refresh scheduler run one loop and
                    # KeyError on KEYCLOAK_ISSUER_URL. Same shape as the sibling.
                    operation_run_reaper_enabled=False,
                    # #3212 flight recorder added a trace-retention reaper to
                    # the lifespan, gated on FLIGHT_RECORDER_REAPER_ENABLED
                    # (default on). Pin it off — a bare MagicMock attribute is
                    # truthy, so without this the gate reads True and the real
                    # start_flight_recorder_reaper runs _reap_loop, which hits
                    # the real get_settings() -> KeyError on KEYCLOAK_ISSUER_URL
                    # (this test pins no env).
                    flight_recorder_reaper_enabled=False,
                    # S19 #307 added the audit raw-payload age-off reaper to
                    # the lifespan, gated on RAW_PAYLOAD_PRUNE_ENABLED (default
                    # on). Pin it off — a bare MagicMock attribute is truthy, so
                    # without this the gate reads True and the real
                    # start_audit_raw_payload_reaper is called, whose
                    # task-creation yield lets the unconditionally started
                    # topology refresh scheduler run one loop iteration, which
                    # hits the real get_settings() -> KeyError on
                    # KEYCLOAK_ISSUER_URL (this test pins no env).
                    raw_payload_prune_enabled=False,
                    # #3734 request usage prune starts when retention is set
                    # (not None). A bare MagicMock attribute is not None, so
                    # pin it to None (collection off) for the same reason.
                    request_usage_retention_days=None,
                ),
            ),
            patch("meho_backplane.main.start_memory_expiry_sweeper"),
            patch("meho_backplane.main.stop_memory_expiry_sweeper", new=AsyncMock()),
            patch("meho_backplane.main.start_topology_history_retention_sweeper"),
            patch(
                "meho_backplane.main.stop_topology_history_retention_sweeper",
                new=AsyncMock(),
            ),
            patch("meho_backplane.main.start_grant_expiry_sweeper"),
            patch("meho_backplane.main.stop_grant_expiry_sweeper", new=AsyncMock()),
            # G11.3-T2 (#823) scheduler + G11.3-T4 (#825) agent_run-reaper
            # + G11.3-T3 (#824) event-drain + #2322 approval-expiry patches
            # combined via ``patch.multiple`` to stay under CPython's "too
            # many statically nested blocks" limit (20) the parenthesised
            # ``with`` form imposes.
            # Same G3.11-T10 #1253 shape as the sibling lifespan test —
            # registry is empty under the mocks, so skip the catalog
            # coverage validator. Folded into patch.multiple to fit
            # under CPython's 20-statically-nested-block limit.
            patch.multiple(
                "meho_backplane.main",
                start_scheduler=MagicMock(),
                stop_scheduler=AsyncMock(),
                start_knowledge_upkeep=MagicMock(),
                stop_knowledge_upkeep=AsyncMock(),
                # #2505 sensor check-runner — defensive patch (see the sibling
                # lifespan test) so the real runner can never start here.
                start_sensor_runner=MagicMock(),
                stop_sensor_runner=AsyncMock(),
                # #2547 broadcast-announcement retention sweeper. Defensive
                # patch (gated on broadcast_announcement_prune_enabled) so the
                # real sweeper never starts its get_settings() tick read and
                # KeyErrors on KEYCLOAK_ISSUER_URL in this env-free lifespan test.
                start_announcement_retention_sweeper=MagicMock(),
                stop_announcement_retention_sweeper=AsyncMock(),
                # #2756 per-tick evidence retention sweeper (same #2547 mould,
                # gated on checks_evidence_prune_enabled). Same defensive patch
                # so the real sweeper never starts its get_settings() tick read
                # and KeyErrors on KEYCLOAK_ISSUER_URL in this env-free test.
                start_evidence_retention_sweeper=MagicMock(),
                stop_evidence_retention_sweeper=AsyncMock(),
                start_agent_run_reaper=MagicMock(),
                stop_agent_run_reaper=AsyncMock(),
                start_event_drain=MagicMock(),
                stop_event_drain=AsyncMock(),
                # #2322 — pinned off via the gate above; patched defensively
                # (see the sibling lifespan test) so the real env-reading
                # sweeper can never start in this env-free test.
                start_approval_expiry_sweeper=MagicMock(),
                stop_approval_expiry_sweeper=AsyncMock(),
                # #2501 gateway dead-man sweeper — same defensive patch.
                start_gateway_deadman_sweeper=MagicMock(),
                stop_gateway_deadman_sweeper=AsyncMock(),
                # #3193 gateway un-reported-mint security-alarm sweeper — same
                # defensive patch (the gate above is pinned off) so a future
                # default flip can't smuggle the real sweeper (and its
                # get_settings() tick read) back into this env-free test.
                start_gateway_unreported_mint_sweeper=MagicMock(),
                stop_gateway_unreported_mint_sweeper=AsyncMock(),
                # #3079 async governed dispatch operation_run reaper — same
                # defensive patch (the gate above is pinned off) so a future
                # default flip can't smuggle the real reaper (and the topology
                # scheduler yield it triggers) back into this env-free test.
                start_operation_run_reaper=MagicMock(),
                stop_operation_run_reaper=AsyncMock(),
                # S19 #307 audit raw-payload age-off reaper — same defensive
                # patch (the gate above is pinned off) so a future default flip
                # can't smuggle the real reaper (and the topology scheduler
                # yield its task creation triggers) back into this env-free test.
                start_audit_raw_payload_reaper=MagicMock(),
                stop_audit_raw_payload_reaper=AsyncMock(),
                # #4901 agent session store cleanup -- on by default, so the
                # real loop (and the topology scheduler yield its task
                # creation triggers) must stay out of this env-free test.
                start_session_store_cleanup=MagicMock(),
                stop_session_store_cleanup=AsyncMock(),
                # #6214 passkey touch clean-up: on by default, keep it out too.
                start_presence_challenge_cleanup=MagicMock(),
                stop_presence_challenge_cleanup=AsyncMock(),
                start_stored_answer_retention=MagicMock(),
                stop_stored_answer_retention=AsyncMock(),
                load_catalog=MagicMock(),
                validate_catalog_registry_coverage=MagicMock(),
                stamp_catalog_profiled_connectors=AsyncMock(),
                restore_ingested_profiled_connectors=AsyncMock(),
                # #3640 result-read pool sizing reads real settings fields;
                # keep it out of this env-free test.
                configure_result_read_admission=MagicMock(),
                shutdown_result_read_admission=MagicMock(),
            ),
        ):
            gen = lifespan(None)  # type: ignore[arg-type]
            await gen.__aenter__()
            # Lifespan __aexit__ must NOT propagate the engine-dispose
            # failure (otherwise the per-disposer try/except in main.py
            # didn't catch it) and MUST still call dispose_broadcast_client.
            await gen.__aexit__(None, None, None)
        broadcast_disposed.assert_awaited_once()

    asyncio.run(_run())
