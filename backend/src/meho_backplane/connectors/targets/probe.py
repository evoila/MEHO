# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Targetless typed ``targets.probe`` op: detect a target's product and version.

``targets.probe`` lets an agent run detection on a target with one
operation. It runs :func:`~meho_backplane.api.v1.targets.probe_and_store_fingerprint`,
the same code as REST ``POST /api/v1/targets/{name}/probe``: find the
target in the caller's tenant (name, alias or id), pick its connector, ask
the system for its product and version, and store the answer in
``targets.fingerprint``. Connectors pick their implementation from that
stored answer, so a target an agent registered with ``targets.register``
is ready to use after one ``targets.probe``.

Risk level ``caution``: the op reads the system and writes the detected
fields of MEHO's own target row, so the rule table counts it as a change.
Role: like the REST route, it needs the ``operator`` or ``tenant_admin``
role; a ``read_only`` login is refused
before the target is looked up. The result holds the detected fields only,
not the connector's ``extras``. With the switch ``TARGETS_PROBE_REASON`` on,
it also holds ``reason`` (why a detection failed, one fixed list for every
connector kind), and the operation's text for the agent says what to do for
each reason. With the switch off, the result, its schema and that text are
those of v0.49.0. The stored probe result holds ``reason`` in both cases.

Policy for the named target: the op is targetless, so the dispatcher's
policy gate runs with no target and a grant that names one target does not
match there. The handler finds the target and then checks MEHO's policy for
``targets.probe`` on that target
(:func:`~meho_backplane.operations.secondary_target_policy.secondary_target_refusal`),
before the system is contacted and before anything is stored. A deny for
that target refuses the call.

A call that waits for approval (an agent with a ``needs-approval`` grant)
runs, once approved, as the reviewer. So the park records who asked and
the requester's policy on the named target
(:func:`targets_probe_preflight`, through
:func:`~meho_backplane.operations.secondary_target_policy.requester_policy_preflight`),
and the approved run checks the requester again. A deny for the target
added while the request waited still stops it.

The target is found as the caller may see it
(:func:`~meho_backplane.operations.secondary_target_policy.seen_by_caller`):
in the handler and in the check when the call starts to wait. A hosted
agent with a connector list sees only the targets of those connectors, and
an MCP session with a profile only the targets of the profile's connectors.
In the run of an approved request the profile is the one of the session
that asked, whoever runs the request, also the same person in the web
console. A target outside that view gets the answer of a name with no
target: nothing is probed and nothing is stored.
"""

from __future__ import annotations

import os
import uuid
from typing import TYPE_CHECKING, Any, Final, get_args

import structlog
from fastapi import HTTPException

from meho_backplane.api.v1.targets import (
    _NO_TARGET_BY_ID_MESSAGE,
    probe_and_store_fingerprint,
    resolve_route_target,
)
from meho_backplane.auth.operator import TenantRole
from meho_backplane.auth.store_errors import logs_without_store_text
from meho_backplane.connectors._shared.fingerprint import SecretReadAnswer
from meho_backplane.connectors.schemas import ProbeFailureReason
from meho_backplane.connectors.targets.ops import (
    _GROUP_KEY,
    _GROUP_WHEN_TO_USE,
    TARGETS_REGISTRY_CONNECTOR_ID,
)
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.operations.secondary_target_policy import (
    SecondaryTargetWrite,
    requester_policy_preflight,
    secondary_target_refusal,
    seen_by_caller,
)
from meho_backplane.operations.typed_register import register_typed_operation
from meho_backplane.settings import parse_bool_env
from meho_backplane.targets.resolver import AmbiguousTargetError, TargetNotFoundError

if TYPE_CHECKING:
    from sqlalchemy.ext.asyncio import AsyncSession

    from meho_backplane.auth.operator import Operator
    from meho_backplane.operations._preview import PreviewContext
    from meho_backplane.retrieval.embedding import EmbeddingService

__all__ = [
    "TARGETS_PROBE_OP_ID",
    "TARGETS_PROBE_PARAMETER_SCHEMA",
    "TARGETS_PROBE_RESPONSE_SCHEMA",
    "TARGETS_PROBE_RESPONSE_SCHEMA_WITH_REASON",
    "gone_target_answer",
    "probe_policy_refusal",
    "probe_reason_on",
    "register_targets_probe_operation",
    "targets_probe",
    "targets_probe_preflight",
]

TARGETS_PROBE_OP_ID: Final[str] = "targets.probe"

#: The policy check for the target named in the params. The dispatcher
#: checks ``targets.probe`` with no target; this checks it on the found
#: target, so a grant that names the target counts.
_PROBE_ON_TARGET: Final[SecondaryTargetWrite] = SecondaryTargetWrite(
    connector_id=TARGETS_REGISTRY_CONNECTOR_ID,
    op_ids=(TARGETS_PROBE_OP_ID,),
    target_label="target",
)

_NULLABLE_STRING: Final[list[str]] = ["string", "null"]

#: The reasons of a failed detection, as ``reason`` lists them.
PROBE_FAILURE_REASONS: Final[tuple[str, ...]] = get_args(ProbeFailureReason)

TARGETS_PROBE_PARAMETER_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "name": {
            "type": "string",
            "minLength": 1,
            "description": (
                "Name, alias or id of the target, as `list_targets` shows it. "
                "Only targets of your own tenant are found."
            ),
        },
    },
    "required": ["name"],
    "additionalProperties": False,
    "examples": [{"name": "<target-name>"}],
}

TARGETS_PROBE_RESPONSE_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "target_id": {"type": "string", "description": "UUID of the probed target."},
        "name": {"type": "string", "description": "Name of the probed target."},
        "vendor": {"type": "string", "description": "Detected vendor."},
        "product": {"type": "string", "description": "Detected product."},
        "version": {"type": _NULLABLE_STRING, "description": "Detected version, if known."},
        "build": {"type": _NULLABLE_STRING, "description": "Detected build, if known."},
        "edition": {"type": _NULLABLE_STRING, "description": "Detected edition, if known."},
        "reachable": {
            "type": "boolean",
            "description": "False when the connector could not reach the system.",
        },
        "probed_at": {
            "type": "string",
            "format": "date-time",
            "description": "When the detection ran (UTC).",
        },
        "probe_method": {
            "type": "string",
            "description": "How the connector detected it, for example an API endpoint.",
        },
    },
    "required": [
        "target_id",
        "name",
        "vendor",
        "product",
        "version",
        "build",
        "edition",
        "reachable",
        "probed_at",
        "probe_method",
    ],
}

#: The response schema with the switch ``TARGETS_PROBE_REASON`` on.
TARGETS_PROBE_RESPONSE_SCHEMA_WITH_REASON: dict[str, Any] = {
    **TARGETS_PROBE_RESPONSE_SCHEMA,
    "properties": {
        **TARGETS_PROBE_RESPONSE_SCHEMA["properties"],
        "reason": {
            "type": _NULLABLE_STRING,
            "enum": [*PROBE_FAILURE_REASONS, None],
            "description": (
                "Null when the detection worked. Else why it failed: "
                "`address_refused` (MEHO's address rule refused the address; "
                "nothing was called), `name_unresolved` (the host name has no "
                "address), `connect_failed` (no connection to the system), "
                "`auth_failed` (the system refused the login), `access_denied` "
                "(the login works, but the account may not read the version), "
                "`tls_failed` (MEHO did not trust the system's certificate, or "
                "it does not match the host name), or `other`."
            ),
        },
    },
    "required": [*TARGETS_PROBE_RESPONSE_SCHEMA["required"], "reason"],
}

_DESCRIPTION = (
    "Detect the product and version of one target of your tenant and store "
    "them on the target. Runs the same code as REST "
    "`POST /api/v1/targets/{name}/probe`. Needs the `operator` or "
    "`tenant_admin` role."
)

_LLM_INSTRUCTIONS: dict[str, Any] = {
    "when_to_call": (
        "After you register a target with targets.register, or when a "
        "target's system was upgraded. MEHO picks the connector "
        "implementation from the detected version."
    ),
    "preconditions": (
        "Needs the `operator` or `tenant_admin` role. The target's product "
        "must have a connector. A connector that needs a login reads it "
        "from the target's secret."
    ),
    "parameter_hints": {
        "name": "Required. Name, alias or id of the target, from list_targets.",
    },
    "output_shape": (
        "{'target_id', 'name', 'vendor', 'product', 'version', 'build', "
        "'edition', 'reachable', 'probed_at', 'probe_method'}"
    ),
    "next_step": (
        "If `reachable` is false, check the target's host and network, then "
        "call again. Otherwise call operations against the target: MEHO now "
        "uses the detected version. An error means nothing was stored."
    ),
}

#: The text for the agent with the switch ``TARGETS_PROBE_REASON`` on.
_LLM_INSTRUCTIONS_WITH_REASON: dict[str, Any] = {
    **_LLM_INSTRUCTIONS,
    "output_shape": (
        "{'target_id', 'name', 'vendor', 'product', 'version', 'build', "
        "'edition', 'reachable', 'probed_at', 'probe_method', 'reason'}"
    ),
    "next_step": (
        "If `reachable` is false, `reason` says why: for `address_refused` or "
        "`name_unresolved` check the target's host; for `connect_failed` "
        "check the host, the port and the network; for `auth_failed` fix the "
        "target's credential; for `access_denied` the account needs the right "
        "to read the product and version; for `tls_failed` fix the target's "
        "certificate settings. Then call again. Otherwise call operations "
        "against the target: MEHO now uses the detected version. An error "
        "means nothing was stored."
    ),
}


def probe_reason_on() -> bool:
    """Return the state of the ``TARGETS_PROBE_REASON`` switch.

    Read from the environment like
    :attr:`~meho_backplane.settings.Settings.targets_probe_reason`, so the
    operation registers also where the full settings cannot load.
    """
    return parse_bool_env(os.environ.get("TARGETS_PROBE_REASON"))


async def probe_policy_refusal(operator: Operator, row: Any) -> str | None:
    """MEHO's policy for ``targets.probe`` on the found target *row*; ``None`` = allowed.

    The one check behind the ``targets.probe`` operation and the REST route
    ``POST /api/v1/targets/{name}/probe``. Returns the refusal reason, which
    names the target.
    """
    return await secondary_target_refusal(operator, _PROBE_ON_TARGET, row)


async def _seen_target(session: AsyncSession, operator: Operator, name: str) -> Any:
    """The target that *name* names (name, alias or id), as *operator* may see it.

    A target outside the view of the caller
    (:func:`~meho_backplane.operations.secondary_target_policy.seen_by_caller`)
    is the ``no_target`` error of a name, alias or id with no target, with
    no close names, as the resolver answers a hosted agent for a target
    outside its connector list. The audit row names no target then.
    """
    row = await seen_by_caller(
        operator, await resolve_route_target(session, operator.tenant_id, name)
    )
    if row is not None:
        return row
    raise _not_seen(name)


async def gone_target_answer(
    operator: Operator, name: str
) -> TargetNotFoundError | AmbiguousTargetError:
    """The answer for *name* when its target left the view, or was removed, during a probe.

    The resolver's own answer of a fresh lookup, with the near-miss names
    the caller may see: the answer of a name that no target has, or of a
    name that fits more than one target.
    :func:`~meho_backplane.api.v1.targets.finish_probe` raises it.
    """
    structlog.contextvars.unbind_contextvars("target_id", "target_name")
    async with get_sessionmaker()() as session:
        try:
            await _seen_target(session, operator, name)
        except (TargetNotFoundError, AmbiguousTargetError) as gone:
            return gone
    return _not_seen(name)


def _not_seen(name: str) -> TargetNotFoundError:
    """The ``no_target`` error for *name*: the one of a name, alias or id with no target.

    The audit row names no target then.
    """
    structlog.contextvars.unbind_contextvars("target_id", "target_name")
    try:
        uuid.UUID(name)
    except ValueError:
        return TargetNotFoundError(name, [])
    return TargetNotFoundError(name, [], message=_NO_TARGET_BY_ID_MESSAGE)


@logs_without_store_text  # the whole probe: no log line holds store text
async def targets_probe(operator: Operator, target: Any, params: dict[str, Any]) -> dict[str, Any]:
    """Detect one target's product and version and store it on the row.

    Op-id: ``targets.probe``. Targetless typed op; the target is named in
    *params*. Refuses a ``read_only`` login, as the REST route does. The
    target is looked up in the operator's tenant only, so a target of
    another tenant is not found; so is a target the caller cannot see
    (:func:`_seen_target`). MEHO's policy for ``targets.probe`` on
    the found target is checked next; a refusal is a :class:`ValueError`
    and the system is not contacted. Service exceptions (unknown target,
    no connector, a connector that fails) are re-raised as
    :class:`ValueError`, like the other ``targets.*`` ops; nothing is
    stored then. Only with ``TARGETS_PROBE_REASON`` on, an error of the
    target is stored as ``reachable=False`` and returned like any other
    result. A target secret MEHO cannot read passes unchanged, so
    the dispatcher answers ``target_secret_not_found`` or
    ``connector_vault_forbidden`` with its ``error_code``, as for a call.
    """
    role = operator.effective_tenant_role
    if role is TenantRole.READ_ONLY:
        raise ValueError(
            f"targets.probe needs the operator or tenant_admin role; your role is {role}"
        )
    sessionmaker = get_sessionmaker()
    try:
        async with sessionmaker() as session, session.begin():
            row = await _seen_target(session, operator, str(params["name"]))
            refusal = await probe_policy_refusal(operator, row)
            if refusal is not None:
                raise ValueError(f"{refusal}. Nothing was probed or stored.")
            # With the switch off, an error of the target that v0.49.0
            # answered as an error is that error, and nothing is stored.
            fp = await probe_and_store_fingerprint(
                session,
                row,
                operator=operator,
                asked_as=str(params["name"]),
                store_target_errors=probe_reason_on(),
            )
            target_id, name = str(row.id), row.name
    except HTTPException as exc:
        detail = exc.detail
        # A failed read at the store keeps the store's status in the error.
        keep_status = not isinstance(detail, str) or isinstance(exc, SecretReadAnswer)
        raise ValueError(f"{exc.status_code}: {detail}" if keep_status else detail) from exc
    return {
        "target_id": target_id,
        "name": name,
        **fp.model_dump(
            mode="json",
            include={
                "vendor",
                "product",
                "version",
                "build",
                "edition",
                "reachable",
                "probed_at",
                "probe_method",
            },
        ),
        # With the switch on the answer always holds ``reason`` (null when the
        # probe worked); with it off it holds no ``reason``, as in v0.49.0.
        **({"reason": fp.reason} if probe_reason_on() else {}),
    }


async def targets_probe_preflight(ctx: PreviewContext) -> dict[str, Any] | None:
    """Record the requester's policy on the named target when the call parks.

    Registered as the park-time permission check of ``targets.probe`` (the
    package ``__init__``). Runs as the requester. Returns the ``requester``,
    ``requester_denied`` and ``requester_reason`` keys of the approval card,
    so a reviewer sees a denied requester and the approved run can check the
    requester again. ``None`` when the target is not found, or the caller
    cannot see it (:func:`_seen_target`): the handler refuses the run itself
    then.
    """
    sessionmaker = get_sessionmaker()
    try:
        async with sessionmaker() as session:
            row = await _seen_target(session, ctx.operator, str(ctx.params.get("name")))
    except HTTPException:
        return None
    return await requester_policy_preflight(ctx.operator, _PROBE_ON_TARGET, row)


async def register_targets_probe_operation(
    *,
    embedding_service: EmbeddingService | None = None,
) -> None:
    """Upsert the ``targets.probe`` typed op into ``endpoint_descriptor``.

    Queued by the package ``__init__``. Uses the same ``registry`` group and
    group text as ``targets.register`` and ``targets.remove``. Safe to run
    twice.
    """
    await register_typed_operation(
        product="targets",
        version="1.x",
        impl_id="targets-registry",
        op_id=TARGETS_PROBE_OP_ID,
        effect="change",
        deletes=False,
        cannot_be_undone=False,
        runs_caller_code=False,
        turns_off_safeguard=False,
        interrupts_service=False,
        credential="none",
        changes_rights=False,
        caller_address=False,
        handler=targets_probe,
        group_key=_GROUP_KEY,
        when_to_use=_GROUP_WHEN_TO_USE,
        summary="Detect a target's product and version and store them on the target.",
        description=_DESCRIPTION,
        parameter_schema=TARGETS_PROBE_PARAMETER_SCHEMA,
        response_schema=(
            TARGETS_PROBE_RESPONSE_SCHEMA_WITH_REASON
            if probe_reason_on()
            else TARGETS_PROBE_RESPONSE_SCHEMA
        ),
        tags=["targets", "registry", "fingerprint"],
        safety_level="caution",
        requires_approval=True,
        llm_instructions=_LLM_INSTRUCTIONS_WITH_REASON if probe_reason_on() else _LLM_INSTRUCTIONS,
        embedding_service=embedding_service,
    )
