# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Approval previews for the two handoff steps.

When ``secret.handoff.export`` or ``secret.handoff.import`` waits for
approval, the approver sees only addresses and the reason: the source or
sink ``{kind, ref}``, the store target name, the handoff life and the
expected SHA-256. The handoff token in the import's params is never
copied into the preview. Neither builder reads a store, so no value can
reach the preview.

Both ops are pinned as credential classes in
:mod:`meho_backplane.broadcast.events`, which suppresses the generic
params echo; a bespoke builder is the only way the approver sees what is
moved (the same pattern as ``secret.move`` in :mod:`.move_preview`).

The card a person reads adds what the approved run is bound to:

* A ``keycloak:`` source of the export names its Keycloak target (id,
  name, host, port, scheme, TLS check, admin login reference) and carries
  the ``grant`` block, as a ``secret.move`` with that source does. Such an
  export is a change of rights: only an admin approves it, in the web
  console, and a platform admin when the realm is MEHO's own login realm.
  The approved run refuses another Keycloak target
  (:func:`~meho_backplane.connectors.keycloak.secret_move_target.check_approved_keycloak_target`).
  The agent's views leave these fields out (:func:`.move_preview.hide_target_cards`).
* The import names its store target (``store``: id, name, host, port,
  scheme, TLS check), only when it is a Vault or OpenBao target. The
  approved run refuses another one before it uses the handoff
  (:func:`.handoff.store_target_card`). The agent's views leave ``store``
  out.

The agent's own ``preview_operation`` gets neither and looks up no target.

The export also has a params check: a source kind the export refuses
(:data:`~.handoff.EXPORT_REFUSED_SOURCE_KINDS`) is refused before the call
waits for approval. A ``keycloak:`` source on another realm than the managed
realm of its target is refused then too, by the same check as in
``secret.move`` (:func:`~.move_preview.check_secret_move_realms`).
"""

from __future__ import annotations

from typing import Any

from meho_backplane.connectors.keycloak.ops_write_platform_reach import secret_move_grant
from meho_backplane.connectors.keycloak.secret_move_target import keycloak_side_card
from meho_backplane.connectors.secret.endpoints import parse_secret_ref
from meho_backplane.connectors.secret.handoff import (
    EXPORT_REFUSED_SOURCE_KINDS,
    STORE_PRODUCT,
    store_target_card,
)
from meho_backplane.connectors.secret.move_preview import (
    check_secret_move_realms,
    has_keycloak_side,
    hide_target_cards,
)
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.operations._park_check import register_park_check
from meho_backplane.operations._preview import (
    PreviewContext,
    register_agent_preview_filter,
    register_person_only_preview_keys,
    register_preview_builder,
)
from meho_backplane.operations._validate import params_problem, register_params_check
from meho_backplane.operations.grant_approval import (
    register_grant_op,
    register_harmless_keys_rule,
    register_rights_change_check,
)
from meho_backplane.targets.resolver import (
    AmbiguousTargetError,
    TargetNotFoundError,
    resolve_target,
)

__all__ = [
    "build_secret_handoff_export_preview",
    "build_secret_handoff_import_preview",
    "check_secret_handoff_export_source",
]


def _ref_summary(raw: object) -> dict[str, str] | None:
    """Return ``{kind, ref}`` for a ``<kind>:<ref>`` string, or ``None`` when malformed."""
    if not isinstance(raw, str):
        return None
    try:
        spec = parse_secret_ref(raw)
    except ValueError:
        return None
    return {"kind": spec.kind, "ref": spec.ref}


def _add_reason(summary: dict[str, Any], params: dict[str, Any]) -> dict[str, Any]:
    reason = params.get("reason")
    if isinstance(reason, str) and reason:
        summary["reason"] = reason
    return summary


async def build_secret_handoff_export_preview(ctx: PreviewContext) -> dict[str, Any] | None:
    """Show the source address and the handoff life. Declines on a malformed ref.

    For the card a person reads, a ``keycloak:`` source also names its
    Keycloak target, and the card carries the ``grant`` block.
    """
    source: dict[str, Any] | None = _ref_summary(ctx.params.get("from"))
    if source is None:
        return None
    summary: dict[str, Any] = {"action": "secret.handoff.export", "source": source}
    if source["kind"] == "keycloak" and not ctx.agent_preview:
        target_name = source["ref"].partition("/")[0].strip()
        source.update(await keycloak_side_card(target_name, ctx.operator))
        grant = await secret_move_grant(ctx)
        if grant is not None:
            summary["grant"] = grant
    ttl = ctx.params.get("ttl_seconds")
    if isinstance(ttl, int):
        summary["handoff_ttl_seconds"] = ttl
    return _add_reason(summary, ctx.params)


async def _store_card(ctx: PreviewContext, name: str) -> dict[str, str] | None:
    """The store target *name* points to now, as the card shows it.

    ``None`` when the name finds no target, or one that is not a store the
    import can use.
    """
    try:
        async with get_sessionmaker()() as session:
            row = await resolve_target(session, ctx.operator.tenant_id, name)
        if row.product != STORE_PRODUCT:
            return None
        return store_target_card(row)
    except (TargetNotFoundError, AmbiguousTargetError, ValueError):
        return None


async def build_secret_handoff_import_preview(ctx: PreviewContext) -> dict[str, Any] | None:
    """Show the store target and the sink address — never the handoff token.

    For the card a person reads, ``store`` also names the target the store
    name points to now: id, name, host, port, scheme and TLS check. A name
    that finds no target gets no ``store``; the approved run then refuses.
    """
    sink = _ref_summary(ctx.params.get("to"))
    store = ctx.params.get("store")
    if sink is None or not isinstance(store, str):
        return None
    summary: dict[str, Any] = {
        "action": "secret.handoff.import",
        "store_target": store,
        "sink": sink,
    }
    if not ctx.agent_preview:
        card = await _store_card(ctx, store)
        if card is not None:
            summary["store"] = card
    expected = ctx.params.get("expect_fingerprint")
    if isinstance(expected, str):
        summary["expect_fingerprint"] = expected.lower()
    return _add_reason(summary, ctx.params)


def check_secret_handoff_export_source(params: dict[str, Any]) -> dict[str, Any] | None:
    """Params check of ``secret.handoff.export``: refuse a source kind the export refuses."""
    source = _ref_summary(params.get("from"))
    if source is None or source["kind"] not in EXPORT_REFUSED_SOURCE_KINDS:
        return None
    return params_problem(
        "from",
        "a source the export reads with your own identity, such as 'vault:<path>#<field>'",
        f"secret.handoff.export does not read from a {source['kind']!r} source; "
        "move the secret to a 'vault:' place with secret.move first",
    )


register_params_check("secret.handoff.export", check_secret_handoff_export_source)
register_park_check("secret.handoff.export", check_secret_move_realms)
register_preview_builder("secret.handoff.export", build_secret_handoff_export_preview)
register_preview_builder("secret.handoff.import", build_secret_handoff_import_preview)
# The store target card is for the person who approves; a caller never reads it.
register_person_only_preview_keys("secret.handoff.import", lambda: False, frozenset({"store"}))
# An export from a ``keycloak:`` source reads a client secret: the same
# change of rights as a ``secret.move`` from that source (:mod:`.move_preview`).
register_agent_preview_filter("secret.handoff.export", hide_target_cards)
register_rights_change_check("secret.handoff.export", has_keycloak_side)
register_grant_op("secret.handoff.export", applies=has_keycloak_side)
register_harmless_keys_rule("secret.handoff.export")
