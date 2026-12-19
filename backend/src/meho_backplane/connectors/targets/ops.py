# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Targetless typed ``targets.register`` / ``targets.remove`` ops + their registrar.

``targets.register`` (#2861) adds a target; ``targets.remove`` (#4623) is
its opposite. The ``targets.remove`` section at the end of this module
explains its approval posture, which differs from ``targets.register``.

The third **synthetic** typed-op product (after ``secret`` and
``topology``): no vendor connector backs it. The op is registered under
the natural key ``(product="targets", version="1.x",
impl_id="targets-registry")``, so the wire ``connector_id`` is
``targets-registry-1.x`` — which round-trips through
:func:`~meho_backplane.operations._lookup.parse_connector_id` back to
``("targets", "1.x", "targets-registry")`` (digit-led version segment,
product = the head's first hyphen segment; the ``secret-broker-1.x`` /
``topology-graph-1.x`` mold, #1577).

Why it exists (Goal #221)
=========================

The targets registry was the only CRUD-shaped registry in MEHO with no
agent-surface write path: ``list_targets`` / ``query_topology`` are
read-only, and REST ``POST /api/v1/targets`` (and the UI) both call
:func:`~meho_backplane.api.v1.targets.create_target` — a human-only
surface. An agent driving the onboarding path had no in-tool equivalent
and fell back to a raw ``POST`` with a hand-minted JWT. Routing the MCP
write front (``meho_targets_register``) through
:func:`~meho_backplane.operations.dispatcher.dispatch` puts it behind
:func:`~meho_backplane.operations._validate.policy_gate` — the single
seam where a ``dangerous``-level write waits for approval as a durable
:class:`~meho_backplane.db.models.ApprovalRequest`. A call of this op
waits for a person unless a standing grant or a run approval covers it.
REST ``POST /api/v1/targets`` with a token becomes a call of this op. The
web console calls the service function directly, so a person in the
browser makes a target at once.

Approval posture:

* ``safety_level="dangerous"`` + ``requires_approval=True``: a call waits
  until a person with ``tenant_admin`` approves it, and a person sees the
  new target's values on the approval card
  (:func:`build_targets_register_preview`) before MEHO stores it. ``host``
  and ``fqdn`` are addresses MEHO connects to (``x-meho-caller-address``),
  and a connector can read rules from ``extras``. The operation declares
  all nine facts, so its level decides the cover: for a service login, a
  standing grant or a run approval runs a call at once, and grant create
  takes such a grant. An agent grant does not let an agent run it.
  ``targets.update`` is ``destructive``, so no cover runs it.
* The role floor is ``tenant_admin``, the same as REST ``POST
  /api/v1/targets`` and the MCP tool. It is registered below with
  :func:`~meho_backplane.operations.role_floors.register_role_floor`, so
  the policy gate refuses a person with a lower role on every path
  (``call_operation``, the REST dispatch route, the CLI), and the
  approval queue refuses an approver with a lower role.
* ``dangerous`` is the level the rule table gives (rule
  ``caller_address``). An agent's call waits for a person, as at any level
  above ``safe``.

The handler is a **module-level** function (no connector instance to
bind), so the dispatcher resolves it with ``connector_instance=None`` /
``target=None``. It builds a
:class:`~meho_backplane.targets.schemas.TargetCreate` from the validated
params and calls :func:`~meho_backplane.api.v1.targets.create_target`
unchanged — product-token validation, ``secret_ref`` tenant-scope guard,
SSRF guard, ``preferred_impl_id`` validation, and JWT-derived
``tenant_id`` all come for free; this shim re-implements none of them.
``tenant_id`` is taken from *operator* inside the service, never from
*params* (``additionalProperties: false`` already rejects a smuggled
``tenant_id`` at the schema layer). ``create_target`` only ``flush``-es
and relies on the caller's transaction, so the handler wraps it in
``session.begin()`` (unlike the topology services, which own their own
transaction).

Validation failures are translated to :class:`ValueError` at this
boundary — :class:`fastapi.HTTPException` (unknown product, out-of-scope
``secret_ref``, unknown ``preferred_impl_id``, duplicate name) from the
service and :class:`pydantic.ValidationError` (SSRF-blocked host, malformed
CA-pin, ``verify_tls``/``tls_ca_pin`` contradiction, forbidden extra
field) from the model — so the dispatcher's ``connector_error`` envelope
carries a clean message the MCP front maps to ``-32602``.
"""

from __future__ import annotations

import shlex
import uuid
from collections.abc import Mapping
from typing import TYPE_CHECKING, Any

from fastapi import HTTPException
from pydantic import BaseModel, ValidationError
from sqlalchemy import select

from meho_backplane.api.v1.targets import (
    count_graph_node_refs,
    create_target,
    soft_delete_target,
)
from meho_backplane.auth.operator import TenantRole
from meho_backplane.connectors.targets.register_secret_ref import machine_secret_ref_refusal
from meho_backplane.connectors.targets.schemas import (
    TARGETS_REGISTER_PARAMETER_SCHEMA,
    TARGETS_REGISTER_RESPONSE_SCHEMA,
    TARGETS_REMOVE_PARAMETER_SCHEMA,
    TARGETS_REMOVE_RESPONSE_SCHEMA,
)
from meho_backplane.connectors.targets.service_refusal import service_refusal_text
from meho_backplane.connectors.vault.target_auth import (
    VAULT_MOUNT_EXTRAS_KEY,
    check_target_login_mount,
)
from meho_backplane.connectors.vault.tenant_paths import tenant_secret_ref
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import Target as TargetORM
from meho_backplane.input_refusal import placed_path, refusal_entries, refusal_text
from meho_backplane.operations._preview import _redact_echoed_params
from meho_backplane.operations._validate import params_problem, register_params_check
from meho_backplane.operations.role_floors import register_role_floor
from meho_backplane.operations.secondary_target_policy import seen_by_caller
from meho_backplane.operations.typed_register import register_typed_operation
from meho_backplane.targets.keycloak_realm_warnings import keycloak_realm_warnings
from meho_backplane.targets.required_extras import (
    KEYCLOAK_PRODUCT,
    KeycloakRealmError,
    check_keycloak_managed_realm,
    has_managed_realm,
)
from meho_backplane.targets.resolver import resolve_target_by_id
from meho_backplane.targets.schemas import NO_DESTINATION_SCREEN, TargetCreate
from meho_backplane.targets.ssrf_guard import (
    TARGET_NETWORKS_COMMAND,
    TARGET_SSRF_ALLOWLIST_ENV,
    TARGET_SSRF_PROTECTED_RANGES_ENV,
    TargetDestinationBlockedError,
    assert_public_destination_without_dns,
)

if TYPE_CHECKING:
    from meho_backplane.auth.operator import Operator
    from meho_backplane.operations._preview import PreviewContext
    from meho_backplane.retrieval.embedding import EmbeddingService

__all__ = [
    "TARGETS_REGISTER_OP_ID",
    "TARGETS_REGISTRY_CONNECTOR_ID",
    "TARGETS_REMOVE_OP_ID",
    "build_targets_register_preview",
    "build_targets_remove_preview",
    "register_targets_registry_operations",
    "targets_register",
    "targets_register_card_warnings",
    "targets_remove",
]

#: Wire connector_id for the synthetic targets-registry product. Must
#: stay parser-compatible: digit-led version suffix, product recoverable
#: as the head's first hyphen segment (see module docstring).
TARGETS_REGISTRY_CONNECTOR_ID = "targets-registry-1.x"

#: Op id — the ``audit_log.path`` string this write correlates on.
TARGETS_REGISTER_OP_ID = "targets.register"

#: Op id of the opposite write. Ends in ``.remove``, one of the delete
#: names in :data:`meho_backplane.delete_names.DELETE_SHAPED_OP_ID_PATTERNS`.
TARGETS_REMOVE_OP_ID = "targets.remove"

_GROUP_KEY = "registry"
_GROUP_WHEN_TO_USE = (
    "Write to the tenant's target registry: register a new target "
    "(name + product + host, plus optional connection detail) so it can "
    "be dispatched against, detect a target's product and version, change "
    "a target's fields, or remove a target whose system is gone. Use "
    "when onboarding a system the agent must later drive — an rke2 "
    "cluster, a vCenter, a DNS server — or when cleaning up after it. "
    "Every registration and every change waits for a person to approve "
    "it; a removal always waits for a second person. "
    "Target reads live on list_targets / query_topology, not here."
)

_DESCRIPTION = (
    "Register a new target in the operator's tenant, reusing the same "
    "service path as REST `POST /api/v1/targets`: product-token "
    "validation, the `secret_ref` tenant-scope guard, the SSRF guard on "
    "`host`/`fqdn`, and the JWT-derived `tenant_id` all apply. "
    "Tenant-scoped automatically — no `tenant_id` argument (cross-tenant "
    "registration is structurally impossible). `fingerprint` is "
    "server-managed and rejected. Needs the `tenant_admin` role, like the "
    "REST route. Every call waits for a person's approval; the approval "
    "card shows the new target's values."
)

_LLM_INSTRUCTIONS: dict[str, Any] = {
    "when_to_use": (
        "Onboard a new target from the agent surface instead of falling "
        "back to a raw REST POST. Supply name + product + host (plus any "
        "optional connection detail); the tenant is taken from your "
        "identity."
    ),
    "preconditions": (
        "A person needs the `tenant_admin` role; any lower role is refused. "
        "Each call waits until a person with that role approves it."
    ),
    "parameter_hints": {
        "name": "Required. Unique within the tenant; the dispatch handle.",
        "product": "Required. A registered connector product token (e.g. 'rke2').",
        "host": "Required. Dialable host/IP; SSRF-screened.",
        "secret_ref": (
            "Optional. Must sit in the tenant's Vault subtree; omit to derive it. "
            "An agent or service login whose call runs without a person's approval "
            "may give only the new target's own path, tenants/<tenant_id>/<name>."
        ),
    },
    "output_shape": "{'target_id', 'name', 'product', 'host', 'tenant_id', 'next_step'}",
    "next_step": (
        "The call waits for approval and then runs with the same params. "
        "The new target is not probed yet. Call targets.probe with its name, "
        "so MEHO detects the product and version and picks the right "
        "connector implementation."
    ),
}


def model_refusal(exc: ValidationError, sent: Mapping[str, Any]) -> str:
    """The text of a refused model check: each field, message and kind, never the input.

    The text reaches the answer, the stored result and the audit row, and
    the input can hold a value of ``extras``. A map key in *sent* (the
    checked fields) is named by its place, not by its text.
    """
    return f"invalid target parameters: {refusal_text(exc, sent=sent)}"


def model_params_problem(model: type[BaseModel], fields: dict[str, Any]) -> dict[str, Any] | None:
    """Check *fields* with *model* before a call can wait for approval.

    Returns the :func:`params_problem` entry of the first error, without
    the input, or ``None``. The check runs again when an approved call
    starts, and its answer is then stored, so the path names a sent map
    key by its place (:func:`~meho_backplane.input_refusal.placed_path`).
    The destination screen with the port is skipped
    (:data:`~meho_backplane.targets.schemas.NO_DESTINATION_SCREEN`), because
    it can do a DNS lookup; the handler runs it.
    """
    try:
        model.model_validate(fields, context={NO_DESTINATION_SCREEN: True})
    except ValidationError as exc:
        error = exc.errors(include_input=False, include_url=False)[0]
        first = refusal_entries([error])[0]
        return params_problem(
            placed_path(error["loc"], fields, kind=str(first["type"])),
            f"{first['msg']} ({first['type']})",
            "Fix this field and send the call again. Nothing was stored.",
        )
    return None


_RESEND = "send the call again. Nothing was stored."


def _register_params_check(params: dict[str, Any]) -> dict[str, Any] | None:
    """Refuse a registration that would fail after approval, before it waits.

    Runs the model check, then the address screen without a DNS lookup
    (an IP address that is not public and not on the allowlist), then the
    ``extras`` a product needs (a Keycloak target's realms, a Vault
    target's login mount). The handler runs the same checks again, and
    the full address screen, when the approved call starts. No text names
    a sent value.
    """
    problem = model_params_problem(TargetCreate, params)
    if problem is not None:
        return problem
    body = TargetCreate.model_validate(params, context={NO_DESTINATION_SCREEN: True})
    return _address_problem(body) or _extras_problem(body)


def _address_problem(body: TargetCreate) -> dict[str, Any] | None:
    for field, value in (("host", body.host), ("fqdn", body.fqdn)):
        if value is None:
            continue
        try:
            assert_public_destination_without_dns(value, body.port)
        except TargetDestinationBlockedError:
            return params_problem(
                field,
                f"a public address, or one on {TARGET_SSRF_ALLOWLIST_ENV}: this "
                "address is private, loopback, link-local or not public in another way",
                "Use a public address, or ask an admin to add the address or its "
                f"range to {TARGET_SSRF_ALLOWLIST_ENV} (on a Linux server install: "
                f"{TARGET_NETWORKS_COMMAND}), then {_RESEND}",
            )
        except ValueError:
            return params_problem(
                field,
                f"MEHO cannot check the address: its {TARGET_SSRF_ALLOWLIST_ENV} or "
                f"{TARGET_SSRF_PROTECTED_RANGES_ENV} setting is not valid",
                f"Ask an admin to fix the setting, then {_RESEND}",
            )
    return None


def _extras_problem(body: TargetCreate) -> dict[str, Any] | None:
    if body.product.strip().lower() == KEYCLOAK_PRODUCT and not has_managed_realm(body.extras):
        return params_problem(
            "extras.managed_realm",
            "the realm this Keycloak target manages; a Keycloak target must name one",
            f"Add extras.managed_realm with the realm name, then {_RESEND}",
        )
    try:
        check_keycloak_managed_realm(body.product, body.extras, quote_value=False)
    except KeycloakRealmError as exc:
        return params_problem("extras", exc.fixed_text, f"Fix the realm name, then {_RESEND}")
    try:
        check_target_login_mount(body.product, body.extras)
    except ValueError as exc:
        return params_problem(
            f"extras.{VAULT_MOUNT_EXTRAS_KEY}", str(exc), f"Fix the mount path, then {_RESEND}"
        )
    return None


register_params_check(TARGETS_REGISTER_OP_ID, _register_params_check)


async def targets_register(
    operator: Operator, target: Any, params: dict[str, Any]
) -> dict[str, Any]:
    """Register a new target in the operator's tenant.

    Op-id: ``targets.register``. Targetless typed op. The dispatcher has
    already validated *params* against
    :data:`~meho_backplane.connectors.targets.schemas.TARGETS_REGISTER_PARAMETER_SCHEMA`.
    Builds a :class:`~meho_backplane.targets.schemas.TargetCreate` and
    delegates to :func:`~meho_backplane.api.v1.targets.create_target`,
    which owns every validation and the audit trail; this shim
    re-implements none of it. ``tenant_id`` comes from *operator* inside
    the service — never from *params*.

    A machine login's call that no person approved may give only the new
    target's own credential path, or none
    (:func:`~meho_backplane.connectors.targets.register_secret_ref.machine_secret_ref_refusal`).

    ``create_target`` relies on the caller's transaction (it ``flush``-es
    but does not commit), so the call is wrapped in ``session.begin()``.
    Model / service validation failures are re-raised as
    :class:`ValueError` so the dispatcher's ``connector_error`` envelope
    maps them to ``-32602`` with a clean message.
    """
    try:
        body = TargetCreate(**params)
    except ValidationError as exc:
        raise ValueError(model_refusal(exc, params)) from None

    sessionmaker = get_sessionmaker()
    try:
        async with sessionmaker() as session, session.begin():
            refusal = await machine_secret_ref_refusal(session, operator, body)
            if refusal is not None:
                raise ValueError(refusal)
            created = await create_target(body=body, operator=operator, session=session)
    except HTTPException as exc:
        raise ValueError(service_refusal_text(exc)) from exc

    return {
        "target_id": str(created.id),
        "name": created.name,
        "product": created.product,
        "host": created.host,
        "tenant_id": str(created.tenant_id),
        "secret_ref": created.secret_ref,
        "secret_ref_derived": created.secret_ref_derived,
        "next_step": _probe_next_step(created.name),
        **({"warnings": list(created.warnings)} if created.warnings else {}),
    }


async def build_targets_register_preview(ctx: PreviewContext) -> dict[str, Any]:
    """Show the new target ``targets.register`` would store, without storing it.

    ``target`` holds every sent field: the name, product, host, ``fqdn``,
    port, ``extras`` (each key and value) and the rest. Values under a
    secret-like name are hidden the same way the generic parameter echo
    hides them; ``secret_ref`` is a Vault path, not a secret, so it shows.
    When the call leaves ``secret_ref`` out, the card shows the default path
    MEHO stores for the name (``secret_ref_derived`` is true). When a live
    target of the caller's tenant has the name already, the preview says the
    call would fail. Reads only.
    """
    shown = _redact_echoed_params(
        dict(ctx.params),
        connector_id=ctx.connector_id,
        tenant=str(ctx.operator.tenant_id),
        op_id=TARGETS_REGISTER_OP_ID,
    )
    name = ctx.params.get("name")
    derived = "secret_ref" not in ctx.params and isinstance(name, str)
    if derived:
        shown["secret_ref"] = tenant_secret_ref(ctx.operator.tenant_id, str(name))
    preview: dict[str, Any] = {
        "action": TARGETS_REGISTER_OP_ID,
        "target": shown,
        "fields": sorted(ctx.params),
        "result_if_run": "created",
        "secret_ref_derived": derived,
    }
    if isinstance(name, str) and await _name_taken(ctx.operator.tenant_id, name):
        preview["result_if_run"] = "fails"
        preview["note"] = "a live target with this name exists in your tenant"
    return preview


async def _name_taken(tenant_id: uuid.UUID, name: str) -> bool:
    async with get_sessionmaker()() as session:
        found = await session.scalar(
            select(TargetORM.id).where(
                TargetORM.tenant_id == tenant_id,
                TargetORM.name == name,
                TargetORM.deleted_at.is_(None),
            )
        )
    return found is not None


def _probe_next_step(name: str) -> str:
    """Tell the caller how to detect the product and version of a new target.

    Registration does not contact the system: its login is often stored
    only after the target exists. So a new target has no fingerprint, and
    the register result names the probe that adds one. The CLI command
    quotes the name for a POSIX shell and ends the options with ``--``, so
    it is safe to copy for any valid name.
    """
    cli_command = f"meho targets probe -- {shlex.quote(name)}"
    return (
        f"Target {name!r} is not probed yet, so MEHO does not know its product "
        f"version. Probe it next: call_operation with connector_id "
        f"{TARGETS_REGISTRY_CONNECTOR_ID!r}, op_id 'targets.probe' and params "
        f"{{'name': {name!r}}}, or `{cli_command}` in the CLI. The probe "
        "runs at once, with no approval."
    )


async def register_targets_registry_operations(
    *,
    embedding_service: EmbeddingService | None = None,
) -> None:
    """Upsert the ``targets.register`` typed op into ``endpoint_descriptor``.

    Queued onto the lifespan-driven registrar list by the package
    ``__init__`` (via ``register_typed_op_registrar``) and run by
    :func:`~meho_backplane.operations.typed_register.run_typed_op_registrars`
    after the connector eager-import pass. Idempotent: a re-run against
    unchanged text is a no-op for the embedding pipeline. The
    ``embedding_service`` kwarg is the test seam every connector registrar
    carries.

    ``safety_level="dangerous"`` + ``requires_approval=True``: every call
    waits for a person (see the module docstring). ``requires_approval=True``
    is also what the address marker on ``host`` and ``fqdn`` sets.
    """
    await register_typed_operation(
        product="targets",
        version="1.x",
        impl_id="targets-registry",
        op_id=TARGETS_REGISTER_OP_ID,
        effect="change",
        deletes=False,
        cannot_be_undone=False,
        runs_caller_code=False,
        turns_off_safeguard=False,
        interrupts_service=False,
        credential="none",
        changes_rights=False,
        caller_address=True,
        handler=targets_register,
        group_key=_GROUP_KEY,
        when_to_use=_GROUP_WHEN_TO_USE,
        summary="Register a new target in the operator's tenant.",
        description=_DESCRIPTION,
        parameter_schema=TARGETS_REGISTER_PARAMETER_SCHEMA,
        response_schema=TARGETS_REGISTER_RESPONSE_SCHEMA,
        tags=["targets", "write", "registry"],
        safety_level="dangerous",
        requires_approval=True,
        llm_instructions=_LLM_INSTRUCTIONS,
        embedding_service=embedding_service,
    )
    await register_typed_operation(
        product="targets",
        version="1.x",
        impl_id="targets-registry",
        op_id=TARGETS_REMOVE_OP_ID,
        effect="change",
        deletes=True,
        cannot_be_undone=True,
        runs_caller_code=False,
        turns_off_safeguard=False,
        interrupts_service=False,
        credential="none",
        caller_address=False,
        handler=targets_remove,
        group_key=_GROUP_KEY,
        when_to_use=_GROUP_WHEN_TO_USE,
        summary="Remove one target of your tenant from MEHO's registry, by its id.",
        description=_REMOVE_DESCRIPTION,
        parameter_schema=TARGETS_REMOVE_PARAMETER_SCHEMA,
        response_schema=TARGETS_REMOVE_RESPONSE_SCHEMA,
        tags=["targets", "write", "registry", "delete"],
        safety_level="dangerous",
        requires_approval=True,
        hard_to_undo="deletes",
        changes_rights=True,
        llm_instructions=_REMOVE_LLM_INSTRUCTIONS,
        embedding_service=embedding_service,
    )


# ---------------------------------------------------------------------------
# targets.remove (#4623)
# ---------------------------------------------------------------------------
#
# The opposite of targets.register. It removes MEHO's record of a target:
# the row is soft-deleted (``deleted_at`` is stamped) and stops resolving.
# The system itself and the Vault secret the target points to stay.
#
# Who may ask: an Operator or an Admin, as a person, an agent login or a
# service login. A Reader is refused.
#
# Who approves: every call waits for a person. The level in force is
# ``destructive`` (a removal cannot be undone, and it is a change of rights
# inside MEHO), so by the one approve rule an Admin or a Platform Admin
# approves it, and no standing grant covers it. An Admin may approve their
# own request; an Operator's request needs an Admin. This is stricter than
# targets.register on purpose: a removal makes every later call against
# the target fail.
#
# Role at the run: like the REST route, only a ``tenant_admin`` login can
# remove a target. The handler checks the login it runs under: the call
# runs after approval, under the person who approved it
# (``resume_dispatch_after_approval``).
#
# ``changes_rights=True``: like ``targets.update``, a removal changes what
# MEHO may reach and with which login, so it is a change of rights inside
# MEHO.
#
# The handler looks the row up by id in the caller's tenant and then calls
# :func:`~meho_backplane.api.v1.targets.soft_delete_target`, the service
# ``DELETE /api/v1/targets/{name}`` calls. The REST route looks up by name;
# this op looks up by id so an alias cannot pick the wrong target.

_REMOVE_DESCRIPTION = (
    "Remove one target of your tenant by its UUID, with the delete service "
    "of REST `DELETE /api/v1/targets/{name}`. Only MEHO's record goes. "
    "An Operator or an Admin may ask. Every call waits until an Admin "
    "(`tenant_admin`) approves it; an Admin may approve their own request."
)

# The policy gate checks the floor for a person on every path, and the
# approval queue checks it for the approver.
register_role_floor(TARGETS_REGISTER_OP_ID, TenantRole.TENANT_ADMIN)


_REMOVE_LLM_INSTRUCTIONS: dict[str, Any] = {
    "when_to_call": (
        "A system you registered as a target is gone (for example a test "
        "system you deleted), and its target should stop showing in "
        "list_targets. Only MEHO's record goes: the system and its Vault "
        "secret stay."
    ),
    "preconditions": (
        "An Operator or an Admin may ask; a Reader is refused. "
        "Get the target's `id` from list_targets; do not pass a name. "
        "Preview the call first: the preview shows the target, its product "
        "and how many topology records point at it. When that count is not "
        "zero, the call fails unless `force` is true."
    ),
    "parameter_hints": {
        "target_id": "Required. The target's UUID from list_targets.",
        "force": "Optional. True removes the target even when topology records point at it.",
    },
    "output_shape": "{'status': 'removed' | 'unchanged', 'target_id', 'name'}",
    "next_step": (
        "Every call waits until an Admin approves it. It then runs under "
        "the approver's login, which needs the `tenant_admin` role. An "
        "Admin may approve their own request; an Operator's request needs "
        "an Admin. After it runs, "
        "list_targets no longer shows the target. `unchanged` means there "
        "was nothing to remove in your tenant."
    ),
}


def _parse_target_id(params: dict[str, Any]) -> uuid.UUID:
    """The ``target_id`` param as a UUID.

    The refusal names the field and the kind of error, never the sent
    value: the text is stored with the audit row.
    """
    try:
        return uuid.UUID(str(params.get("target_id")))
    except ValueError:
        raise ValueError("target_id: the value is not a UUID (uuid_parsing)") from None


async def targets_remove(operator: Operator, target: Any, params: dict[str, Any]) -> dict[str, Any]:
    """Remove one target of the operator's tenant, named by its id.

    Op-id: ``targets.remove``. Targetless typed op. The row is looked up in
    the operator's tenant only (a target of another tenant is not found),
    locked until the removal commits, and handed to
    :func:`~meho_backplane.api.v1.targets.soft_delete_target`,
    which owns the ``graph_node`` check. A missing target returns
    ``unchanged`` instead of an error, so a retry is safe. So does a target
    the caller cannot see: for a hosted agent with a connector list a
    target of another connector, for an MCP session with a profile a target
    of a connector outside the profile, and in the run of an approved
    request one outside the profile of the session that asked, whoever
    runs it
    (:func:`~meho_backplane.operations.secondary_target_policy.seen_by_caller`).
    The lock makes a change of the target in another transaction wait, so
    the row that is removed is the row that was checked.
    Service
    exceptions are re-raised as :class:`ValueError`, like
    :func:`targets_register`.

    The REST route asks for ``tenant_admin``; so does this op. Any other
    role is refused before the target is looked up.
    """
    role = operator.effective_tenant_role
    if role is not TenantRole.TENANT_ADMIN:
        raise ValueError(f"targets.remove needs the tenant_admin role; your role is {role}")
    target_id = _parse_target_id(params)
    force = bool(params.get("force", False))
    sessionmaker = get_sessionmaker()
    try:
        async with sessionmaker() as session, session.begin():
            row = await seen_by_caller(
                operator,
                await resolve_target_by_id(session, operator.tenant_id, target_id, for_update=True),
            )
            if row is None:
                return {"status": "unchanged", "target_id": str(target_id), "name": None}
            name = row.name
            await soft_delete_target(session, row, operator=operator, force=force)
    except HTTPException as exc:
        raise ValueError(service_refusal_text(exc)) from exc
    return {"status": "removed", "target_id": str(target_id), "name": name}


async def targets_register_card_warnings(ctx: PreviewContext) -> list[str]:
    """The realm warnings for the target that ``targets.register`` would create."""
    return keycloak_realm_warnings(ctx.params.get("product"), ctx.params.get("extras"))


async def build_targets_remove_preview(ctx: PreviewContext) -> dict[str, Any] | None:
    """Show what ``targets.remove`` would remove, without changing anything.

    Names the target (id and name), its product (the link MEHO uses to pick
    a connector) and the ``graph_node`` count the delete service checks.
    When no live target with the id exists in the caller's tenant, or the
    caller cannot see it, it says so; the call would return ``unchanged``.
    Reads only.
    """
    target_id = _parse_target_id(ctx.params)
    sessionmaker = get_sessionmaker()
    async with sessionmaker() as session:
        row = await seen_by_caller(
            ctx.operator, await resolve_target_by_id(session, ctx.operator.tenant_id, target_id)
        )
        if row is None:
            return {
                "action": TARGETS_REMOVE_OP_ID,
                "target": None,
                "result_if_run": "unchanged",
                "note": "no live target with this id in your tenant",
            }
        refs = await count_graph_node_refs(session, row.id)
    force = bool(ctx.params.get("force", False))
    return {
        "action": TARGETS_REMOVE_OP_ID,
        "target": {"id": str(row.id), "name": row.name, "host": row.host},
        "connector": {
            "product": row.product,
            "version": row.version,
            "preferred_impl_id": row.preferred_impl_id,
        },
        "graph_node_refs": refs,
        "force": force,
        "result_if_run": "removed" if refs == 0 or force else "fails",
    }
