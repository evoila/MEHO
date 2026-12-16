# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Unit tests for :func:`meho_backplane.features.build_features_block`.

The builder is a pure function over a :class:`Settings` snapshot. Tests
construct :class:`Settings` instances directly (no env var dance, no
``get_settings`` cache mutation) and assert the returned dict.

Coverage matrix (G0.14-T7 #1148):

* Each gated feature returns ``configured: false`` with the right
  ``missing_env`` list when env vars are unset.
* Each gated feature returns ``configured: true`` with an empty
  ``missing_env`` list when env vars are fully wired.
* ``audit_replay`` is the only entry that emits ``capture_mode``; it
  reflects ``MCP_REQUIRE_SESSION_ID`` via the shared
  ``mcp_session_id_capture_mode`` helper (#2700) — ``"when_negotiated"``
  when unset, ``"enforced"`` when set.
* ``approval_queue`` is transitive on ``agent_runtime`` — its
  ``configured`` mirrors ``agent_runtime.configured`` and the
  ``depends_on`` field surfaces the chain.
* ``approval_queue`` does not read the self-approval setting.
* The feature-maturity registry (#2674) covers the #2664 propagation
  plan, honours the tier-conditional field contract, merges into the
  mapped ``/ready`` entries, and never leaks mutable state. Tier
  values are asserted **structurally only** — reclassification must
  remain a one-line registry edit.
"""

from __future__ import annotations

import copy
import re
from typing import Any

import pytest
from cryptography.fernet import Fernet

from meho_backplane.features import (
    _READY_ENTRY_FEATURE,
    FEATURE_MATURITY,
    build_features_block,
)
from meho_backplane.settings import Settings


def _settings_with(**overrides: object) -> Settings:
    """Build a :class:`Settings` with the minimum required fields.

    All gate-relevant fields default to empty (unset) so a test that
    only sets one gate's fields gets ``configured: false`` on the rest.
    The non-gate fields are pinned to valid sentinels so construction
    cannot fail on an unrelated validator.
    """
    base: dict[str, Any] = {
        "keycloak_issuer_url": "https://keycloak.test/realms/meho",
        "keycloak_audience": "meho-backplane",
        "vault_addr": "https://vault.test",
        "database_url": "postgresql+asyncpg://meho:secret@db.test:5432/meho",
        # The four gated features' env vars — empty by default.
        "keycloak_admin_url": "",
        "keycloak_admin_client_id": "",
        "keycloak_admin_client_secret": "",
        "ui_keycloak_client_id": "",
        "ui_keycloak_client_secret": "",
        "ui_session_encryption_key": "",
        "mcp_require_session_id": False,
    }
    base.update(overrides)
    return Settings(**base)  # type: ignore[arg-type]


# ---------------------------------------------------------------------------
# agent_runtime
# ---------------------------------------------------------------------------


def test_agent_runtime_unconfigured_lists_all_three_missing_env_vars() -> None:
    """Unset → ``configured=False`` and all three KEYCLOAK_ADMIN_* listed."""
    block = build_features_block(_settings_with())
    agent_runtime = block["agent_runtime"]
    assert agent_runtime["configured"] is False
    assert agent_runtime["missing_env"] == [
        "KEYCLOAK_ADMIN_URL",
        "KEYCLOAK_ADMIN_CLIENT_ID",
        "KEYCLOAK_ADMIN_CLIENT_SECRET",
    ]
    assert agent_runtime["docs"] == "docs/cross-repo/keycloak-agent-client.md"


def test_agent_runtime_configured_when_all_three_present() -> None:
    """All three set → ``configured=True`` and empty ``missing_env``."""
    block = build_features_block(
        _settings_with(
            keycloak_admin_url="https://keycloak.test/admin/realms/meho",
            keycloak_admin_client_id="meho-admin",
            keycloak_admin_client_secret="s3cret",
        )
    )
    agent_runtime = block["agent_runtime"]
    assert agent_runtime["configured"] is True
    assert agent_runtime["missing_env"] == []
    # Doc reference stays in the block on the happy path too: the
    # operator looking at the configured surface still wants the
    # provenance trail to the doc that explains the setup.
    assert agent_runtime["docs"] == "docs/cross-repo/keycloak-agent-client.md"


def test_agent_runtime_partial_lists_only_unset_env_vars() -> None:
    """Mid-state lists exactly the unset env vars, preserving order."""
    block = build_features_block(
        _settings_with(
            keycloak_admin_url="https://keycloak.test/admin/realms/meho",
            keycloak_admin_client_id="",  # unset
            keycloak_admin_client_secret="s3cret",
        )
    )
    agent_runtime = block["agent_runtime"]
    assert agent_runtime["configured"] is False
    assert agent_runtime["missing_env"] == ["KEYCLOAK_ADMIN_CLIENT_ID"]


# ---------------------------------------------------------------------------
# ui_surface
# ---------------------------------------------------------------------------


def test_ui_surface_unconfigured_lists_all_three_missing_env_vars() -> None:
    """Unset → ``configured=False`` and all three UI_* env vars listed.

    G0.15-T5 (#1214) added ``UI_SESSION_ENCRYPTION_KEY`` to the
    enumerated set. Operators following the ``/ready`` self-doc were
    previously told to set the two client vars and redeploy; the BFF
    then 500'd on first session-cookie write because the Fernet key
    was unset. The block now lists the full set the operator must
    wire — matching :doc:`docs/cross-repo/keycloak-web-client.md`
    Check 3.
    """
    block = build_features_block(_settings_with())
    ui_surface = block["ui_surface"]
    assert ui_surface["configured"] is False
    assert ui_surface["missing_env"] == [
        "UI_KEYCLOAK_CLIENT_ID",
        "UI_KEYCLOAK_CLIENT_SECRET",
        "UI_SESSION_ENCRYPTION_KEY",
    ]
    assert ui_surface["docs"] == "docs/cross-repo/keycloak-web-client.md"


def test_ui_surface_configured_when_all_three_present() -> None:
    """All three set → ``configured=True`` and empty ``missing_env``."""
    block = build_features_block(
        _settings_with(
            ui_keycloak_client_id="meho-web",
            ui_keycloak_client_secret="s3cret",
            ui_session_encryption_key="non-empty-placeholder",
        )
    )
    ui_surface = block["ui_surface"]
    assert ui_surface["configured"] is True
    assert ui_surface["missing_env"] == []


def test_ui_surface_partial_lists_only_unset_env_vars() -> None:
    """Two set, one unset → exactly one env var in ``missing_env``."""
    block = build_features_block(
        _settings_with(
            ui_keycloak_client_id="meho-web",
            ui_keycloak_client_secret="s3cret",
            ui_session_encryption_key="",
        )
    )
    ui_surface = block["ui_surface"]
    assert ui_surface["configured"] is False
    assert ui_surface["missing_env"] == ["UI_SESSION_ENCRYPTION_KEY"]


def test_ui_surface_only_session_key_present_lists_two() -> None:
    """The session-key set on its own leaves the two Keycloak vars listed.

    Guards against the regression where adding the third check
    reorders or shadows the first two. The order must remain
    declaration order: client-id, client-secret, session-key.
    """
    block = build_features_block(
        _settings_with(
            ui_keycloak_client_id="",
            ui_keycloak_client_secret="",
            ui_session_encryption_key="non-empty-placeholder",
        )
    )
    ui_surface = block["ui_surface"]
    assert ui_surface["configured"] is False
    assert ui_surface["missing_env"] == [
        "UI_KEYCLOAK_CLIENT_ID",
        "UI_KEYCLOAK_CLIENT_SECRET",
    ]


# ---------------------------------------------------------------------------
# audit_replay
# ---------------------------------------------------------------------------


def test_audit_replay_capture_mode_reflects_require_session_id() -> None:
    """``capture_mode`` mirrors ``MCP_REQUIRE_SESSION_ID`` via the shared helper.

    #2700: the ``/ready`` ``audit_replay`` block resolves
    ``capture_mode`` from the same
    :func:`~meho_backplane.mcp.server.mcp_session_id_capture_mode`
    helper the ``/status`` surface uses (passed this block's
    ``Settings`` snapshot), so the two agree in **both** env states —
    ``"when_negotiated"`` when ``MCP_REQUIRE_SESSION_ID`` is unset
    (capture is header-driven, not a guarantee), ``"enforced"`` when
    set. The earlier hardcoded ``"enforced"`` contradicted ``/status``
    on a default deploy — exactly the capture-guarantee dishonesty
    #2700 exists to kill.
    """
    audit_replay_off = build_features_block(_settings_with(mcp_require_session_id=False))[
        "audit_replay"
    ]
    assert audit_replay_off["configured"] is True
    assert audit_replay_off["capture_mode"] == "when_negotiated"
    assert audit_replay_off["missing_env"] == []
    # No ``docs`` field — the capture is feature-coupled to MCP
    # itself, not to an admin-configurable knob. Operators don't
    # have a separate setup doc to read.
    assert "docs" not in audit_replay_off

    audit_replay_on = build_features_block(_settings_with(mcp_require_session_id=True))[
        "audit_replay"
    ]
    assert audit_replay_on["configured"] is True
    assert audit_replay_on["capture_mode"] == "enforced"
    assert audit_replay_on["missing_env"] == []
    assert "docs" not in audit_replay_on


# ---------------------------------------------------------------------------
# approval_queue
# ---------------------------------------------------------------------------


def test_approval_queue_unconfigured_when_agent_runtime_unconfigured() -> None:
    """``approval_queue.configured`` mirrors ``agent_runtime.configured``."""
    block = build_features_block(_settings_with())
    approval_queue = block["approval_queue"]
    assert approval_queue["configured"] is False
    assert approval_queue["depends_on"] == "agent_runtime"
    # No ``missing_env`` field — the transitive dependency means
    # the operator's remediation is "configure agent_runtime", not
    # "set a list of env vars on the queue itself".
    assert "missing_env" not in approval_queue


def test_approval_queue_configured_when_agent_runtime_configured() -> None:
    """Once ``agent_runtime`` is wired, the queue activates."""
    block = build_features_block(
        _settings_with(
            keycloak_admin_url="https://keycloak.test/admin/realms/meho",
            keycloak_admin_client_id="meho-admin",
            keycloak_admin_client_secret="s3cret",
        )
    )
    approval_queue = block["approval_queue"]
    assert approval_queue["configured"] is True
    assert approval_queue["depends_on"] == "agent_runtime"


def test_approval_queue_shows_no_self_approval_posture() -> None:
    """The block has no line about whether a person may approve their own request."""
    block = build_features_block(_settings_with())["approval_queue"]
    assert "effective_posture" not in block


def test_ready_yolo_mode_defaults_to_off() -> None:
    """By default ``/ready`` says test mode is off."""
    block = build_features_block(_settings_with())
    assert block["approval_queue"]["yolo_mode"] == "off"
    assert "delegated_decision_posture" not in block["approval_queue"]


def test_ready_yolo_mode_reports_on() -> None:
    """``YOLO_MODE=true`` shows on ``/ready``."""
    block = build_features_block(_settings_with(yolo_mode=True, yolo_mode_robot_sub="robot"))
    assert block["approval_queue"]["yolo_mode"] == "on"


def test_ready_shows_the_sign_in_settings_that_are_left() -> None:
    """``/ready`` shows the limit of a fresh sign-in, and no approval window."""
    block = build_features_block(_settings_with())
    assert "fresh_sign_in_max_age_seconds" not in block["approval_queue"]
    assert block["approval_queue"]["per_action_sign_in_max_age_seconds"] == 300
    assert block["approval_queue"]["one_time_code_acr_values"] == []

    block = build_features_block(
        _settings_with(
            per_action_sign_in_max_age_seconds=120,
            approval_one_time_code_acr_values=("otp",),
        )
    )
    assert block["approval_queue"]["per_action_sign_in_max_age_seconds"] == 120
    assert block["approval_queue"]["one_time_code_acr_values"] == ["otp"]


# ---------------------------------------------------------------------------
# mcp (G0.14-T13 #1202)
# ---------------------------------------------------------------------------


def test_mcp_block_reports_server_pinned_protocol_version() -> None:
    """The ``mcp`` block surfaces the build-time pinned MCP revision.

    Acceptance criterion (G0.14-T13 #1202): ``/ready`` carries a
    ``features.mcp`` sub-block whose ``protocol_version`` field matches
    :data:`~meho_backplane.mcp.schemas.PROTOCOL_VERSION`. The shape
    mirrors ``audit_replay`` (no env var is "missing" — the constant
    is build-time, not deploy-time) and is independent of any
    :class:`Settings` field, so the assertion works against the default
    fixture without further env-var setup.
    """
    from meho_backplane.mcp.schemas import PROTOCOL_VERSION

    block = build_features_block(_settings_with())
    mcp = block["mcp"]
    assert mcp["configured"] is True
    assert mcp["protocol_version"] == PROTOCOL_VERSION
    assert mcp["missing_env"] == []
    # No ``docs`` field — the pinned version is a build-time constant,
    # not an admin-configurable knob. Same reasoning as ``audit_replay``.
    assert "docs" not in mcp


@pytest.mark.parametrize("short", [False, True])
def test_mcp_block_reports_the_short_tool_texts_switch(short: bool) -> None:
    """``/ready`` says whether the short tool texts are on, so a benchmark knows its state."""
    block = build_features_block(_settings_with(mcp_short_tool_texts=short))
    assert block["mcp"]["short_tool_texts"] is short


def test_mcp_block_short_tool_texts_is_off_by_default() -> None:
    assert build_features_block(_settings_with())["mcp"]["short_tool_texts"] is False


@pytest.mark.parametrize("on", [False, True])
def test_mcp_block_reports_the_client_per_tool_kind_switch(on: bool) -> None:
    """``/ready`` says whether Claude Code and Claude Desktop get their own login client."""
    block = build_features_block(_settings_with(mcp_client_per_tool_kind=on))
    assert block["mcp"]["client_per_tool_kind"] is on


def test_mcp_block_client_per_tool_kind_is_off_by_default() -> None:
    assert build_features_block(_settings_with())["mcp"]["client_per_tool_kind"] is False


@pytest.mark.parametrize("on", [False, True])
def test_mcp_block_names_no_connector_profile(on: bool) -> None:
    """``/ready`` needs no login: it says whether the switch is on, never the profile names."""
    profiles = '{"secret-team": {"tools": "investigate", "connectors": ["kubernetes"]}}'
    block = build_features_block(
        _settings_with(mcp_profile_connector_lists=on, mcp_connector_profiles=profiles)
    )
    assert block["mcp"]["profile_connector_lists"] is on
    assert "secret-team" not in repr(block)


# ---------------------------------------------------------------------------
# approval_custody (#3712)
# ---------------------------------------------------------------------------


def test_approval_custody_missing_when_key_unset() -> None:
    """No key: credential-write approvals are denied, and the block says so."""
    block = build_features_block(_settings_with())
    custody = block["approval_custody"]
    assert custody["configured"] is False
    assert custody["custody"] == "missing"
    assert custody["missing_env"] == ["APPROVAL_HANDOFF_ENCRYPTION_KEY"]
    assert custody["docs"] == "docs/codebase/approvals.md"


def test_approval_custody_configured_with_valid_fernet_key() -> None:
    """A valid Fernet key reads as configured, and the key is never echoed."""
    key = Fernet.generate_key().decode()
    block = build_features_block(_settings_with(approval_handoff_encryption_key=key))
    custody = block["approval_custody"]
    assert custody["configured"] is True
    assert custody["custody"] == "configured"
    assert custody["missing_env"] == []
    assert key not in repr(block)


def test_approval_custody_malformed_key_is_not_configured() -> None:
    """A key the Fernet constructor rejects is reported, not trusted."""
    block = build_features_block(_settings_with(approval_handoff_encryption_key="not-a-fernet-key"))
    custody = block["approval_custody"]
    assert custody["configured"] is False
    assert custody["custody"] == "malformed"
    assert custody["missing_env"] == ["APPROVAL_HANDOFF_ENCRYPTION_KEY"]
    assert "not-a-fernet-key" not in repr(block)


# ---------------------------------------------------------------------------
# Block-level shape
# ---------------------------------------------------------------------------


def test_features_block_carries_all_six_entries() -> None:
    """The block enumerates the six gated features by exact key name.

    Operator tooling (and downstream alerting) keys off these names.
    Renaming any of them is a wire-compat break that this assertion
    catches at test time rather than at integration time. The ``mcp``
    entry was added in G0.14-T13 (#1202), ``approval_custody`` in #3712.
    """
    block = build_features_block(_settings_with())
    assert set(block.keys()) == {
        "agent_runtime",
        "ui_surface",
        "audit_replay",
        "approval_queue",
        "approval_custody",
        "vault_tenant_scope",
        "mcp",
    }


@pytest.mark.parametrize(
    "feature",
    [
        "agent_runtime",
        "ui_surface",
        "audit_replay",
        "approval_queue",
        "approval_custody",
        "vault_tenant_scope",
        "mcp",
    ],
)
def test_every_feature_has_configured_bool(feature: str) -> None:
    """Each entry carries a ``configured: bool`` — the load-bearing field."""
    block = build_features_block(_settings_with())
    assert isinstance(block[feature]["configured"], bool)


# ---------------------------------------------------------------------------
# vault_tenant_scope
# ---------------------------------------------------------------------------


def test_vault_tenant_scope_configured_with_default_prefix() -> None:
    """The default prefix keeps the per-tenant path check on."""
    entry = build_features_block(_settings_with())["vault_tenant_scope"]
    assert entry["configured"] is True
    assert entry["missing_env"] == []
    assert entry["docs"] == "docs/codebase/connectors-vault-tenant-scope.md"
    assert entry["maturity"] == "ga"


def test_vault_tenant_scope_unconfigured_with_empty_prefix() -> None:
    """An emptied prefix shows as unconfigured and names the setting to restore."""
    entry = build_features_block(_settings_with(vault_kv_tenant_scope_prefix=""))[
        "vault_tenant_scope"
    ]
    assert entry["configured"] is False
    assert entry["missing_env"] == ["VAULT_KV_TENANT_SCOPE_PREFIX"]


# ---------------------------------------------------------------------------
# Feature-maturity registry (#2674)
# ---------------------------------------------------------------------------

# The /ready-entry → registry-key mapping is a wire contract: #2675-#2678
# key their surface mappings on the registry names, and operator tooling
# reads the merged fields off these /ready entries. Pinned here (rather
# than imported from the module) so remapping an entry is a deliberate
# two-touch change. Tier values are deliberately NOT pinned anywhere in
# this file — reclassification must stay a one-line registry edit
# (#2674 acceptance criterion), so every tier expectation below derives
# from ``FEATURE_MATURITY`` itself.
READY_ENTRY_FEATURE_CONTRACT = {
    "agent_runtime": "agent_runtime",
    "ui_surface": "ui_console",
    "audit_replay": "audit",
    "approval_queue": "approvals",
    "approval_custody": "approvals",
    "vault_tenant_scope": "auth_tenancy",
}

_ISSUE_URL_RE = re.compile(r"^https://github\.com/evoila/meho/issues/\d+$")


def test_ready_entry_mapping_matches_the_contract() -> None:
    """The module's mapping is the pinned contract, key for key.

    The merge tests below derive their expectations from the mapping's
    *values*, so a silent remap between value-identical registry
    entries (``audit``/``approvals`` today; the #2665-tracked beta
    group) would still pass them. Comparing the dicts directly pins
    the mapping itself.
    """
    assert _READY_ENTRY_FEATURE == READY_ENTRY_FEATURE_CONTRACT


def test_maturity_registry_covers_the_2664_classification() -> None:
    """Every feature in the #2664 propagation plan has a registry entry.

    The key set is the cross-surface contract: MCP tools (#2675), CLI
    commands (#2676), /ui areas (#2677), and the docs index / drift
    guard (#2678) all map onto these names. Renaming or dropping a key
    breaks every consumer at once — this pin catches it at test time.
    Adding a feature is an additive change here and in the registry.
    """
    assert set(FEATURE_MATURITY.keys()) == {
        # GA-track
        "audit",
        "memory_knowledge",
        "targets",
        "typed_connector_reads",
        "net_diagnostics",
        "approvals",
        "auth_tenancy",
        # Beta
        "sensors",
        "topology",
        "broadcast",
        "scheduler",
        "ui_console",
        "write_surfaces",
        "gsm_backend",
        "satellite_gateway",
        # Experimental
        "connector_ingest",
        "agent_runtime",
        "doc_collections",
        "two_world_ops",
        "addon_pairing",
    }


@pytest.mark.parametrize("feature_key", sorted(FEATURE_MATURITY.keys()))
def test_registry_entry_shape(feature_key: str) -> None:
    """Each entry honours the tier-conditional field contract.

    * ``maturity`` is one of the three tiers.
    * GA entries carry **neither** ``target_ga`` nor ``tracking`` —
      same absent-not-null convention as ``docs`` on the /ready gates.
    * Non-GA entries carry ``target_ga``. ``tracking`` is a concrete
      ``evoila/meho`` issue URL (the road-to-promotion pointer #2678
      renders) when an open tracker exists, and absent otherwise.
      ``target_ga`` is a milestone string on beta entries
      and may be ``None`` only on experimental ones (outside the 1.0
      promise — no committed milestone to advertise).
    """
    entry = FEATURE_MATURITY[feature_key]
    maturity = entry["maturity"]
    assert maturity in {"ga", "beta", "experimental"}

    if maturity == "ga":
        assert "target_ga" not in entry
        assert "tracking" not in entry
        return

    if "tracking" in entry:
        assert _ISSUE_URL_RE.match(entry["tracking"]), (
            f"{feature_key}: tracking must be an evoila/meho issue URL, got {entry['tracking']!r}"
        )
    assert "target_ga" in entry
    if maturity == "beta":
        assert isinstance(entry["target_ga"], str) and entry["target_ga"]
    else:
        assert entry["target_ga"] is None or (
            isinstance(entry["target_ga"], str) and entry["target_ga"]
        )


@pytest.mark.parametrize(
    ("entry_name", "feature_key"),
    sorted(READY_ENTRY_FEATURE_CONTRACT.items()),
)
def test_ready_entry_merges_registry_maturity_fields(entry_name: str, feature_key: str) -> None:
    """Each mapped /ready entry renders its feature's maturity fields.

    Expectations derive from the registry, not from hardcoded tiers:
    retiering a feature must flip this surface with zero test edits.
    The merge is exactly the registry entry — no extra fields, no
    dropped fields.
    """
    block = build_features_block(_settings_with())
    entry = block[entry_name]
    for field, value in FEATURE_MATURITY[feature_key].items():
        assert entry[field] == value, (
            f"/ready entry {entry_name!r} renders {field}={entry.get(field)!r}; "
            f"registry key {feature_key!r} says {value!r}"
        )
    if FEATURE_MATURITY[feature_key]["maturity"] == "ga":
        assert "target_ga" not in entry
        assert "tracking" not in entry


def test_mcp_entry_carries_no_maturity_fields() -> None:
    """The ``mcp`` entry reports a protocol constant, not a feature.

    Individual MCP tools inherit maturity from their owning feature at
    registration time (#2675); labelling the transport block itself
    would double-count. If ``mcp`` ever becomes a classified feature,
    add it to the registry and the entry mapping together.
    """
    block = build_features_block(_settings_with())
    assert "maturity" not in block["mcp"]
    assert "target_ga" not in block["mcp"]
    assert "tracking" not in block["mcp"]


def test_builder_stays_pure_and_does_not_alias_the_registry() -> None:
    """Purity contract: repeatable output, no shared mutable state.

    Two calls over equivalent :class:`Settings` snapshots return equal
    blocks; mutating a returned entry leaks into neither the registry
    nor a subsequent call's result. Guards against the tempting
    ``block[name] = FEATURE_MATURITY[key]``-style aliasing bug — the
    merge must copy fields into the per-call dict.
    """
    registry_snapshot = copy.deepcopy(FEATURE_MATURITY)

    first = build_features_block(_settings_with())
    second = build_features_block(_settings_with())
    assert first == second

    first["ui_surface"]["maturity"] = "mutated"
    first["ui_surface"]["tracking"] = "https://example.invalid"

    assert registry_snapshot == FEATURE_MATURITY
    third = build_features_block(_settings_with())
    assert third == second
