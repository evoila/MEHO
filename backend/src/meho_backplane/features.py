# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Deploy-time feature-gate visibility for ``/ready``.

v0.6.0 ships four major features that each require additional deploy
configuration not flagged anywhere operator-facing
(consumer feedback signals 16 and 17). The pattern is the same
across all four: the feature's code ships, env vars get added in
:mod:`meho_backplane.settings`, but no ``/ready`` check, no
``docs/RELEASING.md`` callout, no release-body "what won't work out of
the box" section. Operators discover the dependency by hitting the
surface and reading the 503 — or worse, the silent NULL column (audit
replay before T6's fix).

This module exposes the gates as one structured block on ``/ready`` so
an operator's single GET answers: "which features will work out of the
box on my deploy?". Each entry carries:

* ``configured`` — bool. True when every env var the feature requires
  is non-empty.
* ``missing_env`` — list[str]. Names of the env vars the operator still
  needs to set. Empty when ``configured`` is True. Names match the
  ``backend/src/meho_backplane/settings.py`` env-var contract; reading
  the corresponding settings.py field docstring tells the operator
  what the value is for.
* ``docs`` — relative path inside the repo / rendered docs site
  explaining how to provision the missing pieces. Present
  unconditionally on ``agent_runtime`` and ``ui_surface`` (configured
  and unconfigured alike, so the operator looking at the happy-path
  surface still has the provenance trail to the doc that describes
  the setup). Absent on ``audit_replay`` (capture is feature-coupled
  to MCP itself, not to an admin-configurable knob — operators have
  no separate setup doc to read), on the ``mcp`` block (the pinned
  ``protocol_version`` is a build-time constant, not a deploy-time
  knob), and on the transitive ``approval_queue`` entry (which
  surfaces a ``depends_on`` field pointing at ``agent_runtime``
  instead).

The audit-replay entry additionally exposes ``capture_mode`` —
``"when_negotiated"`` on a default deploy, ``"enforced"`` when
``MCP_REQUIRE_SESSION_ID=true``. It is resolved from the same
:func:`~meho_backplane.mcp.server.mcp_session_id_capture_mode` helper
the ``/status`` health surface uses (passed this block's
:class:`Settings` snapshot), so the two surfaces cannot drift (#2700).

Feature-maturity registry (#2674)
---------------------------------

This module is also the **single source of truth for feature
maturity** (#2664): :data:`FEATURE_MATURITY` maps every user-facing
MEHO feature to its tier — ``ga`` / ``beta`` / ``experimental`` — plus,
on non-GA entries, the ``target_ga`` milestone and the ``tracking``
issue URL. Every maturity-labelled surface derives from this one dict.
``/ready`` — the deploy-gate entries this module already emits merge
the maturity fields in (see :data:`_READY_ENTRY_FEATURE`) — is the
only consumer shipped so far; the remaining #2664 surfaces are
planned, not yet implemented:

* MCP tool-description prefixes + ``initialize.instructions`` summary
  and the OpenAPI ``x-maturity`` extension (#2675).
* The CLI command-manifest ``maturity`` field (#2676).
* The ``/ui`` area-header badge chips (#2677).
* The generated docs maturity-index page + CI drift guard (#2678).

Those planned consumers **will import this module** (server-side
render, tool registration, docs build) — deliberately no dedicated
REST read surface: the smallest thing that serves every #2664
consumer is the module itself, and ``/ready`` already carries the
merged view for operator tooling.

Reclassifying a feature (the v0.28 post-eval round, Goal #2661) is a
one-line data edit in :data:`FEATURE_MATURITY`; no surface-specific
edits anywhere. The classification encoded here is the **provisional**
one tabled in #2664, pending clean-room eval round 1 (#2665). Tier
semantics (#2664 entry criteria): ``ga`` features carry the 1.0
stability promise; ``beta`` works end-to-end somewhere real with known,
tracked gaps and may change with deprecation notice; ``experimental``
may change or vanish and sits outside the 1.0 promise.

The module is **pure** — it reads :class:`~meho_backplane.settings.Settings`
and returns a plain :class:`dict`. No I/O, no settings cache mutation,
no environment lookup. Callers that need to test against a synthetic
configuration build a :class:`Settings` instance with the desired
attribute values and pass it in; production paths read
:func:`~meho_backplane.settings.get_settings` once at request time.
This is the same shape :mod:`meho_backplane.api.v1.auth_config` uses
for its discovery payload.

References
----------

* Consumer feedback (canonical): signals
  16 + 17 — the original "expose feature-gate state" flag.
* Convention anchor: :doc:`docs/codebase/error-message-shape.md`
  (G0.14-T11) — the missing-env messages here mirror the convention's
  diagnostic-values + remediation + doc-reference shape.
* Sibling: G0.14-T6 (#1147) landed the shared
  :func:`~meho_backplane.mcp.server.mcp_session_id_capture_mode`
  helper; ``audit_replay.capture_mode`` reads it, and #2700 retired
  the misleading ``"always"`` label in favour of ``"when_negotiated"``.
* Maturity program: #2664 (initiative — classification table + entry
  criteria), #2674 (this registry), #2675-#2678 (surface propagation),
  Goal #2661 milestone plan (v0.28 reclassification, v1.0.0 GA set).
"""

from __future__ import annotations

from typing import Any, Literal, NotRequired, TypedDict

from cryptography.fernet import Fernet

from meho_backplane.settings import Settings
from meho_backplane.yolo_mode import yolo_mode_label

__all__ = [
    "FEATURE_MATURITY",
    "Maturity",
    "MaturityInfo",
    "build_features_block",
]

Maturity = Literal["ga", "beta", "experimental"]

_TRACKER = "https://github.com/evoila/meho/issues"


class MaturityInfo(TypedDict):
    """One :data:`FEATURE_MATURITY` entry.

    ``target_ga`` is present on non-GA entries only, and ``tracking``
    only where an open issue lists the known gaps (mirroring how ``docs``
    is present only where a setup doc exists). A non-GA entry without
    ``tracking`` has no open tracker.
    ``target_ga`` may be ``None`` on ``experimental`` entries: those sit
    outside the 1.0 promise (#2664 entry criteria; several are explicit
    1.0 non-goals in #2661), so advertising a committed milestone would
    overstate exactly the way this program exists to prevent.
    """

    maturity: Maturity
    target_ga: NotRequired[str | None]
    tracking: NotRequired[str]


#: The provisional #2664 classification. Keys are the canonical feature
#: identifiers every surface (#2675-#2678) maps its tools / routes /
#: commands / UI areas onto. Renaming a key is a cross-surface break;
#: retiering one is a one-line edit here and nowhere else.
#:
#: ``tracking`` points at the open issue where the feature's road to
#: promotion is visible today: the concrete gap issue where one exists
#: (first-class GSM chart values), the clean-room eval for
#: beta features whose promotion gate is the eval score itself, and the
#: 1.0 Goal (which schedules the v0.28 re-triage) for
#: experimental features with no committed path. A feature with no open
#: tracker has no ``tracking`` key.
FEATURE_MATURITY: dict[str, MaturityInfo] = {
    # GA-track (provisional): the read/governance/knowledge plane the
    # 2026-07-21 grounding review found provably working in the field.
    "audit": {"maturity": "ga"},
    "memory_knowledge": {"maturity": "ga"},
    "targets": {"maturity": "ga"},
    "typed_connector_reads": {"maturity": "ga"},
    "net_diagnostics": {"maturity": "ga"},
    "approvals": {"maturity": "ga"},
    "auth_tenancy": {"maturity": "ga"},
    # Beta: works end-to-end somewhere real; gaps known and tracked.
    "sensors": {
        "maturity": "beta",
        "target_ga": "v1.0.0",
    },
    "topology": {
        "maturity": "beta",
        "target_ga": "v1.0.0",
        "tracking": f"{_TRACKER}/2665",
    },
    "broadcast": {
        "maturity": "beta",
        "target_ga": "v1.0.0",
        "tracking": f"{_TRACKER}/2665",
    },
    "scheduler": {
        "maturity": "beta",
        "target_ga": "v1.0.0",
    },
    "ui_console": {
        "maturity": "beta",
        "target_ga": "v1.0.0",
        "tracking": f"{_TRACKER}/2665",
    },
    "write_surfaces": {
        "maturity": "beta",
        "target_ga": "v1.0.0",
        "tracking": f"{_TRACKER}/2665",
    },
    "gsm_backend": {
        "maturity": "beta",
        "target_ga": "v1.0.0",
        "tracking": f"{_TRACKER}/2667",
    },
    "satellite_gateway": {
        "maturity": "beta",
        "target_ga": "v1.0.0",
        "tracking": f"{_TRACKER}/2665",
    },
    # Experimental: may change or vanish; outside the 1.0 promise.
    "connector_ingest": {
        "maturity": "experimental",
        "target_ga": None,
        "tracking": f"{_TRACKER}/2661",
    },
    "agent_runtime": {
        "maturity": "experimental",
        "target_ga": None,
    },
    "doc_collections": {
        "maturity": "experimental",
        "target_ga": None,
        "tracking": f"{_TRACKER}/2661",
    },
    "two_world_ops": {
        "maturity": "experimental",
        "target_ga": None,
        "tracking": f"{_TRACKER}/2661",
    },
    # Add-on pairing contract (#2900): the pairing/identity foundation
    # (#3025) — a sibling add-on paired as a scoped Keycloak service
    # principal over a versioned integration contract. Experimental: the
    # contract shape and paired surfaces evolve across the initiative's
    # remaining tasks.
    "addon_pairing": {
        "maturity": "experimental",
        "target_ga": None,
        "tracking": f"{_TRACKER}/2900",
    },
}

#: Which ``/ready`` entry maps to which :data:`FEATURE_MATURITY` key.
#: The block keys are deploy-gate names (what needs wiring); the
#: registry keys are feature names (what carries a promise) — they
#: coincide only for ``agent_runtime``. The ``mcp`` entry is absent by
#: design: it reports a build-time protocol constant, not a classified
#: feature — individual MCP tools inherit maturity from their owning
#: feature at registration time (#2675).
_READY_ENTRY_FEATURE: dict[str, str] = {
    "agent_runtime": "agent_runtime",
    "ui_surface": "ui_console",
    "audit_replay": "audit",
    "approval_queue": "approvals",
    "approval_custody": "approvals",
    "vault_tenant_scope": "auth_tenancy",
}


def _agent_runtime_block(settings: Settings) -> dict[str, Any]:
    """Whether the agent-principal lifecycle surface is operative.

    Configured iff all three :attr:`Settings.keycloak_admin_url`,
    :attr:`Settings.keycloak_admin_client_id`, and
    :attr:`Settings.keycloak_admin_client_secret` are non-empty. Any of
    the three unset surfaces as a 503 from
    ``POST /api/v1/agent-principals`` carrying the same env-var names;
    see :mod:`meho_backplane.api.v1.agent_principals` and
    :func:`meho_backplane.auth.keycloak_admin.KeycloakAdminClient.from_settings`.
    """
    missing: list[str] = []
    if not settings.keycloak_admin_url:
        missing.append("KEYCLOAK_ADMIN_URL")
    if not settings.keycloak_admin_client_id:
        missing.append("KEYCLOAK_ADMIN_CLIENT_ID")
    if not settings.keycloak_admin_client_secret:
        missing.append("KEYCLOAK_ADMIN_CLIENT_SECRET")
    return {
        "configured": not missing,
        "missing_env": missing,
        "docs": "docs/cross-repo/keycloak-agent-client.md",
    }


def _ui_surface_block(settings: Settings) -> dict[str, Any]:
    """Whether the operator-console BFF login flow is operative.

    Configured iff all three :attr:`Settings.ui_keycloak_client_id`,
    :attr:`Settings.ui_keycloak_client_secret`, and
    :attr:`Settings.ui_session_encryption_key` are non-empty. Any of
    the three unset breaks the flow at runtime:

    * ``UI_KEYCLOAK_CLIENT_ID`` / ``UI_KEYCLOAK_CLIENT_SECRET`` unset →
      503 from ``GET /ui/auth/login`` carrying the gold-standard
      :data:`~meho_backplane.ui.auth.flow.MISSING_CLIENT_SECRET_DETAIL`
      message.
    * ``UI_SESSION_ENCRYPTION_KEY`` unset →
      :class:`~meho_backplane.ui.auth.session_store.MissingSessionEncryptionKeyError`
      on the first session-cookie write attempt; the BFF cannot
      Fernet-encrypt the session payload without it. G0.15-T5 (#1214)
      added this third env var to ``missing_env`` so the ``/ready``
      self-doc enumerates the full set the operator must wire —
      previously the block advertised two, the operator set those,
      redeployed, and hit a 500 on first login.

    The doc reference matches the one the 503 cites and where all
    three env vars are documented under Check 3 of
    ``docs/cross-repo/keycloak-web-client.md``.
    """
    missing: list[str] = []
    if not settings.ui_keycloak_client_id:
        missing.append("UI_KEYCLOAK_CLIENT_ID")
    if not settings.ui_keycloak_client_secret.get_secret_value():
        missing.append("UI_KEYCLOAK_CLIENT_SECRET")
    if not settings.ui_session_encryption_key.get_secret_value():
        missing.append("UI_SESSION_ENCRYPTION_KEY")
    return {
        "configured": not missing,
        "missing_env": missing,
        "docs": "docs/cross-repo/keycloak-web-client.md",
    }


def _audit_replay_block(settings: Settings) -> dict[str, Any]:
    """Whether MCP audit replay captures session ids.

    ``capture_mode`` is resolved from the **same helper** the
    ``/status`` health surface uses —
    :func:`~meho_backplane.mcp.server.mcp_session_id_capture_mode` —
    passed this block's :class:`Settings` snapshot so the two surfaces
    can never disagree (#2700). It reads:

    * ``"when_negotiated"`` — the default. A ``Mcp-Session-Id`` header
      is captured into ``audit_log.agent_session_id`` only when the
      client negotiated a session via the ``initialize`` handshake and
      echoes the server-issued id; a header-less call is accepted and
      its row's session id lands as NULL (invisible to session-lineage
      replay). The honest label #2700 landed in place of the earlier
      ``"always"``, which read as a guarantee that every ``method=MCP``
      row carries a session id when in fact header-less callers stay
      out of lineage.
    * ``"enforced"`` — capture works the same way **plus** a missing
      header is rejected with ``-32600`` before any audit row is
      written, so every accepted MCP call carries a session id. Flipped
      on by ``MCP_REQUIRE_SESSION_ID=true``
      (:attr:`Settings.mcp_require_session_id`).

    No env var is "missing" for this feature — capture is
    feature-coupled to MCP itself, not to an admin-configurable knob.
    ``missing_env`` is always ``[]`` and ``configured`` is always
    ``True``; the ``capture_mode`` field is the operative discriminant.
    """
    # Function-local import to break the same features -> mcp import
    # cycle documented on :func:`_mcp_block` (``mcp/__init__`` eagerly
    # pulls ``handlers -> broadcast -> health -> features``). Reached at
    # request time, so the ``import`` is already cached and cheap.
    from meho_backplane.mcp.server import mcp_session_id_capture_mode

    return {
        "configured": True,
        "capture_mode": mcp_session_id_capture_mode(settings),
        "missing_env": [],
    }


def _mcp_block(settings: Settings) -> dict[str, Any]:
    """MCP-layer runtime visibility for ``/ready``.

    ``short_tool_texts`` is the ``MCP_SHORT_TOOL_TEXTS`` switch (#4172), so
    a benchmark knows its state. ``profile_connector_lists`` is the
    ``MCP_PROFILE_CONNECTOR_LISTS`` switch (#6099). ``/ready`` needs no
    login, so it does not name the profiles of ``MCP_CONNECTOR_PROFILES``.
    ``client_per_tool_kind`` is the
    ``MCP_CLIENT_PER_TOOL_KIND`` switch: when on, Claude Code and Claude
    Desktop sign in with their own login client, and ``/ready`` adds
    ``tool_clients`` (:func:`~meho_backplane.auth.tool_clients.tool_clients_report`:
    are these clients in Keycloak). ``protocol_version`` is the spec revision
    the server pins (:data:`~meho_backplane.mcp.schemas.PROTOCOL_VERSION`),
    so a deploy operator can answer "which MCP revision will this server
    negotiate with my clients?" from a single GET without a login.
    Mirrors the ``mcp_session_id_capture`` precedent (G0.14-T6 #1147):
    single-field operator visibility into the MCP layer's runtime
    state, with the matching field on
    :class:`~meho_backplane.api.v1.health.HealthResponse` so both
    surfaces stay consistent.

    No env var is "missing" — :data:`PROTOCOL_VERSION` is a build-time
    constant, not an admin-configurable knob; ``missing_env`` is
    therefore always ``[]`` and ``configured`` is always ``True``. The
    block does not carry a ``docs`` field for the same reason the
    ``audit_replay`` block doesn't: there is no deploy-time setup
    document an operator needs to read to "turn this on".

    G0.14-T13 (#1202) shipped this as the **observability** half of the
    MCP ``initialize`` mismatch handling — the behaviour half (refusing
    / down-negotiating / version-conditional capability advertisement)
    is explicit follow-up work, gated on demand evidence from real
    deployments. Operators reading this field can see which revision a
    given server pins; the matching
    ``mcp_initialize_protocol_version_mismatch`` WARNING log (emitted
    by :func:`~meho_backplane.mcp.server._initialize`) gives them the
    converse — which clients are pinned to a different revision.
    """
    # Function-local import: it breaks the cycle
    # ``features -> mcp.schemas -> mcp/__init__ -> mcp.handlers ->
    # broadcast -> health -> features``. ``mcp/__init__.py`` imports its
    # handlers eagerly, and ``health.py`` imports this module at the top.
    from meho_backplane.mcp.schemas import PROTOCOL_VERSION

    return {
        "configured": True,
        "protocol_version": PROTOCOL_VERSION,
        "short_tool_texts": settings.mcp_short_tool_texts,
        "profile_connector_lists": settings.mcp_profile_connector_lists,
        "client_per_tool_kind": settings.mcp_client_per_tool_kind,
        "missing_env": [],
    }


def _approval_queue_block(settings: Settings) -> dict[str, Any]:
    """Whether the agent-grant approval queue is operative.

    The approval queue is transitive on the agent runtime: if the
    agent-principal surface is unreachable (Keycloak admin not
    configured), no agent has identity, so the approval queue has
    nothing to queue against. The block exposes
    ``depends_on="agent_runtime"`` instead of a separate
    ``missing_env`` so the operator's remediation chain is one step
    deep ("configure agent_runtime, the queue activates").

    ``yolo_mode`` is ``"on"`` or ``"off"``: whether test mode
    (``YOLO_MODE``, :mod:`meho_backplane.yolo_mode`) is on. With it on, one
    robot login approves waiting requests in the web console, and a
    delegated decision (an ``Instructed-by:`` block) is allowed.

    ``one_time_code_acr_values`` (#3979) are the ``acr`` values that an
    approval row records as a one-time code step (empty = off).
    ``per_action_sign_in_max_age_seconds`` is how old a sign-in may be for
    a step that needs a fresh one: turning approval off or lowering a risk
    level, removing a block on the person's own login, and approving the
    person's own change of rights. An approve of any other request needs
    only a normal session. ``presence_touch`` (#6215) is ``APPROVAL_PRESENCE_TOUCH``:
    whether a console approve of a ``dangerous`` or ``destructive`` request
    also runs a passkey touch (``off``, ``observe`` or ``required``).
    """
    agent_runtime = _agent_runtime_block(settings)
    return {
        "configured": agent_runtime["configured"],
        "depends_on": "agent_runtime",
        "yolo_mode": yolo_mode_label(settings),
        "per_action_sign_in_max_age_seconds": settings.per_action_sign_in_max_age_seconds,
        "one_time_code_acr_values": list(settings.approval_one_time_code_acr_values),
        "presence_touch": settings.approval_presence_touch,
    }


def _approval_custody_block(settings: Settings) -> dict[str, Any]:
    """Whether credential-write approvals can be parked (#3712).

    Every ``credential_write`` operation that needs approval stores its
    input encrypted under :attr:`Settings.approval_handoff_encryption_key`
    (#3537). Without a valid Fernet key the dispatcher denies the
    operation before it parks. This entry shows that state before the
    first denial, not after it.

    ``custody`` is ``"configured"``, ``"missing"`` (the env var is empty)
    or ``"malformed"`` (set, but not a valid Fernet key). Both
    ``"missing"`` and ``"malformed"`` list the env var in ``missing_env``,
    because in both cases the operator must set a valid value. The key
    value itself never appears in the block.
    """
    key = settings.approval_handoff_encryption_key
    if not key:
        custody = "missing"
    else:
        try:
            Fernet(key.encode("ascii"))
        except ValueError:
            custody = "malformed"
        else:
            custody = "configured"
    configured = custody == "configured"
    return {
        "configured": configured,
        "custody": custody,
        "missing_env": [] if configured else ["APPROVAL_HANDOFF_ENCRYPTION_KEY"],
        "docs": "docs/codebase/approvals.md",
    }


def _vault_tenant_scope_block(settings: Settings) -> dict[str, Any]:
    """Whether the Vault tenant-scope prefix check is on.

    ``VAULT_KV_TENANT_SCOPE_PREFIX`` is set by default; a deployment that
    clears it turns the per-tenant path check off for every ``vault.kv.*``
    call. Until now that state showed only in one startup log line. It is
    reported here so ``/ready`` and ``meho_status`` carry it, and the
    ``vault_tenant_scope_enforced`` gauge mirrors it for dashboards.
    """
    enforced = bool(settings.vault_kv_tenant_scope_prefix)
    return {
        "configured": enforced,
        "missing_env": [] if enforced else ["VAULT_KV_TENANT_SCOPE_PREFIX"],
        "docs": "docs/codebase/connectors-vault-tenant-scope.md",
    }


def build_features_block(settings: Settings) -> dict[str, dict[str, Any]]:
    """Return the ``features`` block exposed under ``/ready``.

    Pure function over a :class:`Settings` snapshot — no env reads, no
    cache mutation, no I/O. Callers compose this into the ``/ready``
    payload directly; tests build a :class:`Settings` instance with
    the attribute values under test and assert against the returned
    dict.

    The six entries (``agent_runtime``, ``ui_surface``,
    ``audit_replay``, ``approval_queue``, ``approval_custody``, ``mcp``)
    match the gated features the release ships plus the MCP-layer
    visibility block (G0.14-T13 #1202). ``approval_custody`` (#3712)
    reports whether the credential-write approval key is usable. The
    block is **closed** by design: adding a new
    gated feature is an additive change to this function and the
    corresponding entry in the ``docs/RELEASING.md`` post-deploy
    enablement section; renaming one is a wire-compat break for
    operator tooling that reads ``/ready``.

    Every entry with a :data:`_READY_ENTRY_FEATURE` mapping additionally
    carries the merged :data:`FEATURE_MATURITY` fields (#2674):
    ``maturity`` always, plus ``target_ga`` / ``tracking`` on non-GA
    features. The ``mcp`` entry carries none — see
    :data:`_READY_ENTRY_FEATURE` for why. Additive only: operator
    tooling keyed on the pre-#2674 fields is unaffected.

    Shape (verified by the issue body):

    .. code-block:: json

        {
          "agent_runtime":  {"configured": <bool>, "missing_env": [...], "docs": "...",
                             "maturity": "experimental", "target_ga": null},
          "ui_surface":     {"configured": <bool>, "missing_env": [...], "docs": "...",
                             "maturity": "beta", "target_ga": "v1.0.0",
                             "tracking": "https://github.com/evoila/meho/issues/2665"},
          "audit_replay":   {"configured": true,   "capture_mode": "...", "missing_env": [],
                             "maturity": "ga"},
          "approval_queue": {"configured": <bool>, "depends_on": "agent_runtime",
                             "yolo_mode": "on" | "off",
                             "maturity": "ga"},
          "approval_custody": {"configured": <bool>,
                               "custody": "configured" | "missing" | "malformed",
                               "missing_env": [...], "docs": "docs/codebase/approvals.md",
                               "maturity": "ga"},
          "vault_tenant_scope": {"configured": <bool>, "missing_env": [...],
                                 "docs": "docs/codebase/connectors-vault-tenant-scope.md",
                                 "maturity": "ga"},
          "mcp":            {"configured": true,   "protocol_version": "...",
                             "short_tool_texts": <bool>,
                             "profile_connector_lists": <bool>, "missing_env": []}
        }
    """
    block: dict[str, dict[str, Any]] = {
        "agent_runtime": _agent_runtime_block(settings),
        "ui_surface": _ui_surface_block(settings),
        "audit_replay": _audit_replay_block(settings),
        "approval_queue": _approval_queue_block(settings),
        "approval_custody": _approval_custody_block(settings),
        "vault_tenant_scope": _vault_tenant_scope_block(settings),
        "mcp": _mcp_block(settings),
    }
    for entry_name, feature_key in _READY_ENTRY_FEATURE.items():
        block[entry_name].update(FEATURE_MATURITY[feature_key])
    return block
