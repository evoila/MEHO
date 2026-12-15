# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Targetless typed ``targets.update`` op: change fields of one target.

``targets.update`` changes the stored fields of one target of the
caller's tenant, for example a wrong ``secret_ref`` or a new host. It
runs :func:`~meho_backplane.api.v1.targets.apply_target_update`, the same
code as REST ``PATCH /api/v1/targets/{name}``. So every check of that route
applies here too: the product check, the ``secret_ref`` tenant check,
the host check, the TLS checks, the merge of ``secret_field_map``, the
platform-admin check on the Vault login keys in ``extras``, the audit of
TLS and capture changes, and the drop of kept logins after a connection
change. This module checks none of them again.

The target is named by its id, as ``list_targets`` shows it, never by
name. A name or alias could point at another target by the time an
approved call runs. Only targets of the caller's tenant are found. The
row found by id is locked and changed; MEHO does not look it up again
by name.

For a hosted agent with a connector list, a target of another connector
counts as not there. For an MCP session with a profile, so does a target of
a connector outside the profile, as in ``list_targets``: in the preview and
when the call runs. In the run of an approved request that is the profile
of the session that asked, whoever runs the request
(:func:`~meho_backplane.operations.secondary_target_policy.seen_by_caller`).
So a target that moved outside that profile while the request waited gets
the answer of a missing target, and nothing is changed.

Like ``PATCH``, only the fields in the call change. An explicit ``null``
clears a field that can be empty (``fqdn``, ``secret_ref``, ``notes`` and
the other nullable fields). ``name`` is not a field here: a rename is a
remove and a new register.

Approval and role:

* ``safety_level="dangerous"`` + ``requires_approval=True``: every call
  waits until a person with ``tenant_admin`` approves it. ``host`` and
  ``fqdn`` are addresses MEHO connects to (``x-meho-caller-address``), and
  the call can also change ``secret_ref``, so a changed target is checked
  by a person before MEHO uses it. REST ``PATCH`` with a token (``meho
  targets update``) becomes a call of this op; only the web console
  changes a target at once.
* ``changes_rights=True``: a target's address and sign-in settings decide
  where MEHO sends its logins, so a change of a target is a change of
  rights inside MEHO.
* The role floor is ``tenant_admin``, the same as REST ``PATCH``. It is
  registered below, so the policy gate refuses a person with a lower role
  on every path (``call_operation``, the REST dispatch route, the CLI,
  the MCP tool), and the approval queue refuses an approver with a lower
  role.
"""

from __future__ import annotations

from enum import Enum
from typing import TYPE_CHECKING, Any, Final

import structlog
from fastapi import HTTPException
from pydantic import ValidationError

from meho_backplane.api.v1.targets import apply_target_update, screen_destination_change
from meho_backplane.auth.operator import TenantRole
from meho_backplane.connectors.schemas import AuthModel
from meho_backplane.connectors.targets.ops import (
    _GROUP_KEY,
    _GROUP_WHEN_TO_USE,
    _parse_target_id,
    model_params_problem,
    model_refusal,
)
from meho_backplane.connectors.targets.service_refusal import service_refusal_text
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.op_classes import declare_hidden_stored_map_values
from meho_backplane.operations._preview import _redact_echoed_params
from meho_backplane.operations._validate import params_problem, register_params_check
from meho_backplane.operations.role_floors import register_role_floor
from meho_backplane.operations.secondary_target_policy import seen_by_caller
from meho_backplane.operations.typed_register import register_typed_operation
from meho_backplane.settings import get_settings
from meho_backplane.targets.extras_changes import (
    apply_extras_changes,
    extras_change_keys,
    merge_extras_changes,
)
from meho_backplane.targets.keycloak_realm_warnings import keycloak_realm_warnings
from meho_backplane.targets.resolver import resolve_target_by_id
from meho_backplane.targets.schemas import TargetUpdate
from meho_backplane.targets.ssrf_guard import TargetDestinationBlockedError

if TYPE_CHECKING:
    from meho_backplane.auth.operator import Operator
    from meho_backplane.operations._preview import PreviewContext
    from meho_backplane.retrieval.embedding import EmbeddingService

__all__ = [
    "TARGETS_UPDATE_OP_ID",
    "TARGETS_UPDATE_PARAMETER_SCHEMA",
    "TARGETS_UPDATE_RESPONSE_SCHEMA",
    "build_targets_update_preview",
    "register_targets_update_operation",
    "targets_update",
    "targets_update_card_warnings",
]

TARGETS_UPDATE_OP_ID: Final[str] = "targets.update"

_NULLABLE_STRING: Final[list[str]] = ["string", "null"]

TARGETS_UPDATE_PARAMETER_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "target_id": {
            "type": "string",
            "format": "uuid",
            "description": (
                "UUID of the target to change, as `list_targets` returns it in "
                "`id`. Never the name: a name or alias could point at another "
                "target. Only targets of your own tenant are found."
            ),
        },
        "aliases": {
            "type": "array",
            "items": {"type": "string"},
            "description": "New list of alternate names. `[]` removes all aliases.",
        },
        "product": {
            "type": "string",
            "minLength": 1,
            "maxLength": 100,
            "description": "New product token; must be a registered connector product.",
        },
        "version": {
            "type": _NULLABLE_STRING,
            "maxLength": 100,
            "description": "New product version. `null` clears it.",
        },
        "host": {
            "type": "string",
            "minLength": 1,
            "maxLength": 512,
            "description": "New host or IP. Checked like on register.",
            "x-meho-caller-address": True,
        },
        "port": {
            "type": ["integer", "null"],
            "minimum": 1,
            "maximum": 65535,
            "description": "New TCP port. `null` uses the connector default.",
        },
        "fqdn": {
            "type": _NULLABLE_STRING,
            "description": "New fully-qualified domain name. `null` clears it.",
            "x-meho-caller-address": True,
        },
        "secret_ref": {
            "type": _NULLABLE_STRING,
            "description": (
                "New Vault path to the target's credential. Must lie within "
                "your tenant's secret path. `null` clears it."
            ),
        },
        "auth_model": {
            "type": "string",
            "enum": [m.value for m in AuthModel],
            "description": "New per-target identity model.",
        },
        "verify_tls": {
            "type": "boolean",
            "description": (
                "Whether MEHO checks the target's TLS certificate. `false` is "
                "audited. Cannot be `false` together with a `tls_ca_pin`."
            ),
        },
        "tls_ca_pin": {
            "type": _NULLABLE_STRING,
            "description": "New PEM CA bundle to trust for this target. `null` clears it.",
        },
        "tls_server_name": {
            "type": _NULLABLE_STRING,
            "maxLength": 512,
            "description": "New TLS server name, when it differs from `host`. `null` clears it.",
        },
        "vpn_required": {
            "type": "boolean",
            "description": "Whether a VPN must be up to reach the target.",
        },
        "secret_field_map": {
            "type": ["object", "null"],
            "additionalProperties": {"type": _NULLABLE_STRING},
            "description": (
                "Entries are merged into the stored map: a string value adds or "
                "replaces an entry, a `null` value removes it. `null` for the "
                "whole map clears it."
            ),
        },
        "extras": {
            "type": "object",
            "description": "New connector-specific metadata. Replaces the stored map.",
        },
        "extras_changes": {
            "type": "object",
            "minProperties": 1,
            "description": (
                "Changes single keys of the stored `extras`. A value sets or "
                "replaces that key and keeps its type (text, number, `true` or "
                "`false`, list, map). A `null` value removes that key. Keys you "
                "do not name keep their value. MEHO merges when the change runs, "
                "so a key added while the call waited stays. Not together with "
                "`extras`. The answer names the keys set and removed, never a "
                "value, and a warning names a key, not its value; read the "
                "target to see the values."
            ),
        },
        "notes": {
            "type": _NULLABLE_STRING,
            "description": "New free-text notes. `null` clears them.",
        },
        "preferred_impl_id": {
            "type": _NULLABLE_STRING,
            "maxLength": 200,
            "description": (
                "New connector-implementation choice, checked against the "
                "implementations of the product. `null` clears it."
            ),
        },
        "flight_recorder_capture": {
            "type": ["boolean", "null"],
            "description": (
                "`true` or `false` sets the flight recorder capture for this "
                "target; `null` returns it to the tenant default."
            ),
        },
    },
    "required": ["target_id"],
    "additionalProperties": False,
    "examples": [{"target_id": "<target-uuid>", "secret_ref": "<vault-path>"}],
}

TARGETS_UPDATE_RESPONSE_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "target_id": {"type": "string", "description": "UUID of the changed target."},
        "name": {"type": "string", "description": "Name of the changed target."},
        "product": {"type": "string", "description": "Product of the target after the change."},
        "version": {
            "type": _NULLABLE_STRING,
            "description": "Version of the target after the change, if known.",
        },
        "host": {"type": "string", "description": "Host of the target after the change."},
        "updated_fields": {
            "type": "array",
            "items": {"type": "string"},
            "description": "Names of the fields the call changed.",
        },
        "extras_keys_set": {
            "type": "array",
            "items": {"type": "string"},
            "description": (
                "Only present when the call sent `extras_changes`: the keys of "
                "`extras` it set. Names only, never a value."
            ),
        },
        "extras_keys_removed": {
            "type": "array",
            "items": {"type": "string"},
            "description": (
                "Only present when the call sent `extras_changes`: the keys of `extras` it removed."
            ),
        },
        "warnings": {
            "type": "array",
            "items": {"type": "string"},
            "description": (
                "Only present when a setting is allowed but risky, for example a "
                "Keycloak target that manages the realm MEHO itself signs in with. "
                "With `extras_changes` a line names the key, not its value. "
                "Tell the person about each line."
            ),
        },
    },
    "required": ["target_id", "name", "product", "version", "host", "updated_fields"],
}

_DESCRIPTION = (
    "Change fields of one target of your tenant, named by its UUID, with the "
    "code of REST `PATCH /api/v1/targets/{name}`. Only the sent fields "
    "change; `null` clears a field that can be empty. Needs `tenant_admin`; "
    "each call waits for a person's approval."
)

_LLM_INSTRUCTIONS: dict[str, Any] = {
    "when_to_call": (
        "A target has a wrong or old field, for example a wrong `secret_ref`, "
        "a new host or a new port. Use it instead of removing and registering "
        "the target again."
    ),
    "preconditions": (
        "A person needs the `tenant_admin` role; any lower role is refused. "
        "Each call waits until a person with that role approves it. "
        "Get the target's `id` from list_targets; do not pass a name. "
        "Send at least one field to change."
    ),
    "parameter_hints": {
        "target_id": "Required. The target's UUID from list_targets.",
        "secret_ref": "Optional. A Vault path inside your tenant's secret path.",
        "host": "Optional. The new host or IP.",
        "extras_changes": (
            "Optional. To change one key of `extras` and keep the others, send "
            "this map: a value sets the key, `null` removes it. Not together "
            "with `extras`, which replaces the whole map."
        ),
    },
    "output_shape": (
        "{'target_id', 'name', 'product', 'version', 'host', 'updated_fields'}; "
        "with `extras_changes` also 'extras_keys_set' and 'extras_keys_removed' "
        "(key names, no values); 'warnings' when a setting is risky"
    ),
    "next_step": (
        "The call waits for approval and then runs with the same params. "
        "When you changed the host, port, product or version, call "
        "targets.probe so MEHO detects the product and version again."
    ),
}

# The policy gate checks the floor for a person on every path, and the
# approval queue checks it for the approver.
register_role_floor(TARGETS_UPDATE_OP_ID, TenantRole.TENANT_ADMIN)

# A value of extras_changes can be secret only next to a stored key (a
# stored "name": "password"), which the stored request does not show. So
# when the request runs or ends, every value goes and the key names stay.
declare_hidden_stored_map_values(TARGETS_UPDATE_OP_ID, "extras_changes")


def _update_params_problem(params: dict[str, Any]) -> dict[str, Any] | None:
    """Refuse fields the model refuses before a call can wait for approval.

    ``extras`` together with ``extras_changes`` gets its own plain answer.
    """
    if "extras" in params and "extras_changes" in params:
        return params_problem(
            "extras_changes",
            "either extras or extras_changes, not both",
            "Send extras_changes to change single keys, or extras to replace "
            "the whole map. Nothing was changed.",
        )
    return model_params_problem(TargetUpdate, {k: v for k, v in params.items() if k != "target_id"})


register_params_check(TARGETS_UPDATE_OP_ID, _update_params_problem)


def _update_fields(params: dict[str, Any]) -> dict[str, Any]:
    fields = {k: v for k, v in params.items() if k != "target_id"}
    if not fields:
        raise ValueError(
            "targets.update needs at least one field to change besides target_id; "
            "nothing was changed"
        )
    return fields


def _screen_sent_destination(body: TargetUpdate, row: Any) -> None:
    """Refuse a change that leaves a destination that is not public.

    Runs :func:`~meho_backplane.api.v1.targets.screen_destination_change`
    on the sent fields and the stored row, so a port-only change is checked
    too. The error keeps the usual "invalid target parameters" shape.
    """
    try:
        screen_destination_change(body.model_dump(exclude_unset=True), row)
    except TargetDestinationBlockedError as exc:
        raise ValueError(f"invalid target parameters: {exc}") from exc


async def targets_update(operator: Operator, target: Any, params: dict[str, Any]) -> dict[str, Any]:
    """Change the sent fields of one target of the operator's tenant.

    Op-id: ``targets.update``. Targetless typed op; the target is named by
    ``target_id`` in *params*. The row is looked up by id in the operator's
    tenant only and locked until the change commits; that row goes to
    :func:`~meho_backplane.api.v1.targets.apply_target_update`. A missing
    or deleted target, a target the caller cannot see
    (:func:`~meho_backplane.operations.secondary_target_policy.seen_by_caller`),
    a call with no field and every service or model
    check failure is a :class:`ValueError`; nothing is changed then.
    """
    target_id = _parse_target_id(params)
    fields = _update_fields(params)
    try:
        body = TargetUpdate(**fields)
    except ValidationError as exc:
        raise ValueError(model_refusal(exc, fields)) from None

    sessionmaker = get_sessionmaker()
    try:
        async with sessionmaker() as session, session.begin():
            row = await seen_by_caller(
                operator,
                await resolve_target_by_id(session, operator.tenant_id, target_id, for_update=True),
            )
            if row is None:
                raise ValueError(
                    f"no live target with id {target_id} in your tenant; nothing was changed"
                )
            structlog.contextvars.bind_contextvars(target_id=str(row.id), target_name=row.name)
            _screen_sent_destination(body, row)
            updated = await apply_target_update(row, body, operator, session)
    except HTTPException as exc:
        raise ValueError(service_refusal_text(exc)) from exc

    # With extras_changes the answer holds no value of the extras, so a
    # warning names the key, not the realm.
    warnings = keycloak_realm_warnings(
        updated.product, updated.extras, name_realm=body.extras_changes is None
    )
    return {
        "target_id": str(updated.id),
        "name": updated.name,
        "product": updated.product,
        "version": updated.version,
        "host": updated.host,
        "updated_fields": sorted(body.model_fields_set),
        # Key names only: this answer is stored with the audit row and the
        # approval request, so it holds no value of the extras.
        **(extras_change_keys(body.extras_changes) if body.extras_changes else {}),
        **({"warnings": warnings} if warnings else {}),
    }


def _preview_changes(row: Any, params: dict[str, Any], ctx: PreviewContext) -> dict[str, Any]:
    """Map each sent field to ``{"from": <stored value>, "to": <new value>}``.

    Secret-shaped values are hidden the same way the generic parameter echo
    hides them. ``secret_ref`` is a Vault path, not a secret, so it shows.
    """
    changes = {
        field: {"from": _stored_value(getattr(row, field, None)), "to": value}
        for field, value in params.items()
        if field not in ("target_id", "extras_changes")
    }
    shown = _redact_echoed_params(
        changes,
        connector_id=ctx.connector_id,
        tenant=str(ctx.operator.tenant_id),
        op_id=TARGETS_UPDATE_OP_ID,
    )
    if isinstance(params.get("extras_changes"), dict):
        shown["extras_changes"] = _extras_changes_card(row, params["extras_changes"], ctx)
    return shown


def _extras_changes_card(
    row: Any, extras_changes: dict[str, Any], ctx: PreviewContext
) -> dict[str, Any]:
    """Each named key with its stored value and its new value (``null`` = removed).

    The hiding runs on the whole stored map and the whole map after the
    change, in the shape of the card of a full ``extras`` change, and only
    then the named keys are picked. So a value is hidden here when the card
    of a full ``extras`` change hides it, also when the key that makes it
    secret (for example ``"name": "password"`` next to ``"value"``) is not
    named. The map after the change is the map the change stores (the same
    merge), so a stored key with a ``null`` value stays in it.
    """
    stored = dict(row.extras or {})
    merged = apply_extras_changes(stored, extras_changes)
    hidden = _redact_echoed_params(
        {"extras": {"from": stored, "to": merged}},
        connector_id=ctx.connector_id,
        tenant=str(ctx.operator.tenant_id),
        op_id=TARGETS_UPDATE_OP_ID,
    )["extras"]
    return {
        key: {"from": hidden["from"].get(key), "to": hidden["to"].get(key)}
        for key in extras_changes
    }


def _stored_value(value: Any) -> Any:
    return value.value if isinstance(value, Enum) else value


async def build_targets_update_preview(ctx: PreviewContext) -> dict[str, Any] | None:
    """Show which target ``targets.update`` would change, and each change.

    Names the target (id, name, host) and its connector link. ``changes``
    holds each sent field with its stored value and its new value, so the
    approver sees for example the new host. The agent's own preview holds
    ``changes`` only with ``PREVIEW_TYPED_WRITES`` on. When no live target with the
    id exists in the caller's tenant, or the caller cannot see it, it says
    so; the call would fail.
    Reads only.
    """
    target_id = _parse_target_id(ctx.params)
    fields = sorted(k for k in ctx.params if k != "target_id")
    sessionmaker = get_sessionmaker()
    async with sessionmaker() as session:
        row = await seen_by_caller(
            ctx.operator, await resolve_target_by_id(session, ctx.operator.tenant_id, target_id)
        )
    if row is None:
        return {
            "action": TARGETS_UPDATE_OP_ID,
            "target": None,
            "fields": fields,
            "result_if_run": "fails",
            "note": "no live target with this id in your tenant",
        }
    preview: dict[str, Any] = {
        "action": TARGETS_UPDATE_OP_ID,
        "target": {"id": str(row.id), "name": row.name, "host": row.host},
        "connector": {
            "product": row.product,
            "version": row.version,
            "preferred_impl_id": row.preferred_impl_id,
        },
        "fields": fields,
        "result_if_run": "updated" if fields else "fails",
    }
    # The approver always sees each change; the agent's own preview only
    # with PREVIEW_TYPED_WRITES on.
    if not ctx.agent_preview or get_settings().preview_typed_writes:
        preview["changes"] = _preview_changes(row, ctx.params, ctx)
    return preview


async def targets_update_card_warnings(ctx: PreviewContext) -> list[str]:
    """The realm warnings for the target as it will be after ``targets.update``.

    A sent ``product`` or ``extras`` replaces the stored one; ``extras_changes``
    is merged into it; a field that is
    not sent keeps its stored value. No live target that the caller can see
    gives no warning: the call would fail.
    """
    target_id = _parse_target_id(ctx.params)
    sessionmaker = get_sessionmaker()
    async with sessionmaker() as session:
        row = await seen_by_caller(
            ctx.operator, await resolve_target_by_id(session, ctx.operator.tenant_id, target_id)
        )
    if row is None:
        return []
    extras = ctx.params.get("extras", row.extras)
    if isinstance(ctx.params.get("extras_changes"), dict):
        try:
            extras = merge_extras_changes(row.extras, ctx.params["extras_changes"])
        except HTTPException:
            return []
    return keycloak_realm_warnings(ctx.params.get("product", row.product), extras)


async def register_targets_update_operation(
    *,
    embedding_service: EmbeddingService | None = None,
) -> None:
    """Upsert the ``targets.update`` typed op into ``endpoint_descriptor``.

    Queued by the package ``__init__``. Uses the same ``registry`` group and
    group text as the other ``targets.*`` ops. Safe to run twice.
    ``requires_approval=True`` is also what the address marker on ``host``
    and ``fqdn`` sets.
    """
    await register_typed_operation(
        product="targets",
        version="1.x",
        impl_id="targets-registry",
        op_id=TARGETS_UPDATE_OP_ID,
        effect="change",
        deletes=True,
        cannot_be_undone=True,
        runs_caller_code=False,
        turns_off_safeguard=True,
        interrupts_service=False,
        credential="none",
        caller_address=True,
        handler=targets_update,
        group_key=_GROUP_KEY,
        when_to_use=_GROUP_WHEN_TO_USE,
        summary="Change fields of one target of your tenant, by its id.",
        description=_DESCRIPTION,
        parameter_schema=TARGETS_UPDATE_PARAMETER_SCHEMA,
        response_schema=TARGETS_UPDATE_RESPONSE_SCHEMA,
        tags=["targets", "write", "registry"],
        safety_level="dangerous",
        requires_approval=True,
        changes_rights=True,
        llm_instructions=_LLM_INSTRUCTIONS,
        embedding_service=embedding_service,
    )
