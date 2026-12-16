# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The agent rules in the import plan.

:func:`agents_plan` adds to the diff of :func:`~meho_backplane.policy.service.build_plan`:

* for a tenant's file: ``agents`` (the rules added, changed and removed),
  ``runs_at_once`` (for each role, the operations that start to run at once
  for a personal agent), and ``service_agent_runs_at_once`` (when
  ``service_agent`` rules are present or affected). ``agents`` only when
  one side has a rule; the run lists also when only ``approvals`` changes
  and an operation then runs at once.
* for the install's file, with that flag: ``agents_above_limit``,
  each tenant with a stored ``personal_agent`` or ``service_agent`` rule
  above the file's outer limit, with one warning each. Only when there is
  such a tenant.

``runs_at_once`` comes from the decision of a call: the policy gate
(:func:`~meho_backplane.operations._validate.gate_decision`) is asked for
each operation and each role, once with the stored policy files and once
with the file in the place of the tenant's stored one. So the list holds
exactly the calls whose answer changes to "run", for every kind of
operation, also a multi-step one.

The card asks with no params, so it cannot know the realm of a Keycloak
write. When the policy lets such a write run and only the gate's check
of the realm makes it wait (rule ``model:protected_realm_waits``), the
write can start to run in an ordinary realm, when the target's risk level
allows it (the card asks with no target). The card lists it, with the
line :data:`PROTECTED_REALM_NOTE`.

The card asks with no target, so it cannot know a high-risk target, which
can make a listed call wait for a person. A plan that lists an operation
says so next to the list: ``runs_at_once_note`` (:data:`NO_TARGET_NOTE`).

It reads the database and writes nothing. The rules themselves are in
:mod:`meho_backplane.policy.agent_rules`.
"""

from __future__ import annotations

import asyncio
import uuid
from dataclasses import replace
from typing import Any, Final

import structlog
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from meho_backplane.auth.operator import Operator, PrincipalKind, TenantRole
from meho_backplane.db.models import EndpointDescriptor, PermissionVerdict, TenantPolicy
from meho_backplane.logging import quiet_info_lines
from meho_backplane.operations._code_presence import code_may_be_missing, code_missing_connectors
from meho_backplane.operations._lookup import (
    enabled_for_tenant_clause,
    installed_owner_clause,
    visible_scope_clause,
)
from meho_backplane.operations.call_level import call_level
from meho_backplane.operations.card_reads import card_reads
from meho_backplane.operations.decide_call import REALM_RULE, CallFacts, PolicyDocuments
from meho_backplane.policy.agent_rules import (
    RULE_CALLERS,
    RULE_ROLES,
    AgentRule,
    agents_diff,
    rule_for,
    rule_ref,
    rules_above_limits,
    rules_from_document,
)
from meho_backplane.policy.approvals_part import approvals_diff, not_readable_in
from meho_backplane.policy.classification import Scope
from meho_backplane.policy.explain_asker import WHAT_IF_SUB
from meho_backplane.policy.limits import agent_limit
from meho_backplane.policy.store import connector_id_of

__all__ = ["NO_TARGET_NOTE", "PROTECTED_REALM_NOTE", "agents_plan"]

#: The sentence next to the per-role list (``runs_at_once_note``), when it lists an operation.
NO_TARGET_NOTE = (
    "The list is worked out with no target, so on a high-risk target a listed call "
    "can wait for a person."
)

#: The line on a card item that runs in an ordinary realm only.
PROTECTED_REALM_NOTE = (
    "It can start to run in an ordinary realm when the target's risk level allows it. "
    "In a protected realm (MEHO's own login realm, master, the admin realm of the "
    "target) it waits for a person."
)

#: The card's answer for a call that runs in an ordinary realm only.
_ORDINARY_REALM = "runs_in_an_ordinary_realm"

#: The card gives the event loop a turn after this many operations.
_ROWS_PER_TURN: Final[int] = 250

_log = structlog.get_logger(__name__)

#: The tenant role of each rule role.
_TENANT_ROLE: dict[str, TenantRole] = {
    "Reader": TenantRole.READ_ONLY,
    "Operator": TenantRole.OPERATOR,
    "Admin": TenantRole.TENANT_ADMIN,
}


def _personal_agent(tenant_id: uuid.UUID, role: str) -> Operator:
    """A made-up person of *role* who calls with a token: the ``personal_agent`` column."""
    return Operator(
        sub=WHAT_IF_SUB,
        tenant_id=tenant_id,
        tenant_role=_TENANT_ROLE[role],
        principal_kind=PrincipalKind.USER,
        raw_jwt="",
        in_code_kind="personal_agent",
    )


def _service_agent(tenant_id: uuid.UUID, role: str) -> Operator:
    """A made-up service login of *role*: the ``service_agent`` column."""
    return Operator(
        sub=WHAT_IF_SUB,
        tenant_id=tenant_id,
        tenant_role=_TENANT_ROLE[role],
        principal_kind=PrincipalKind.SERVICE,
        raw_jwt="",
        in_code_kind="service_agent",
    )


async def _visible_rows(session: AsyncSession, tenant_id: uuid.UUID) -> list[EndpointDescriptor]:
    """Each operation a call by a login of the tenant finds.

    The same rows as dispatch
    (:func:`~meho_backplane.operations._lookup.lookup_descriptor`): the
    tenant's own copy of a connector in place of the built-in rows, the
    tenant's on/off choice of a built-in operation, and the installed
    packages. A row whose code is missing is left out: the same rows as
    :func:`~meho_backplane.operations._code_presence.row_code_missing`, with
    one read for all connectors.
    """
    stmt = select(EndpointDescriptor).where(
        visible_scope_clause(
            EndpointDescriptor,
            tenant_id=tenant_id,
            product=EndpointDescriptor.product,
            version=EndpointDescriptor.version,
            impl_id=EndpointDescriptor.impl_id,
        ),
        enabled_for_tenant_clause(tenant_id=tenant_id),
        installed_owner_clause(),
    )
    rows = list((await session.execute(stmt)).scalars())
    if not any(code_may_be_missing(row) for row in rows):
        return rows
    missing = await code_missing_connectors(session, operator_tenant_id=tenant_id)
    return [
        row
        for row in rows
        if not (
            code_may_be_missing(row)
            and (row.tenant_id, row.product, row.version, row.impl_id) in missing
        )
    ]


async def _runs_at_once(
    session: AsyncSession,
    tenant_id: uuid.UUID,
    *,
    before: PolicyDocuments,
    after: PolicyDocuments,
    rules: list[AgentRule],
    include_service_agent: bool,
) -> tuple[dict[str, list[dict[str, str]]], dict[str, list[dict[str, str]]]]:
    """For each role, operations that start to run at once with *after*, not with *before*.

    Computes both ``personal_agent`` (``machine=False``) and, when
    *include_service_agent* is true, ``service_agent`` (``machine=True``).
    Each answer is the real answer of the policy gate for a call with no
    target and no params.

    The gate's reads are made once for all operations
    (:func:`~meho_backplane.operations.card_reads.card_reads`), its info
    lines are left out of the log, and the loop gives the event loop a turn
    every :data:`_ROWS_PER_TURN` operations, so the health check still answers.
    """
    personal_out: dict[str, list[dict[str, str]]] = {role: [] for role in RULE_ROLES}
    service_out: dict[str, list[dict[str, str]]] = {role: [] for role in RULE_ROLES}
    rows = await _visible_rows(session, tenant_id)
    async with card_reads(session, tenant_id, rows):
        with quiet_info_lines():
            for index, row in enumerate(rows):
                if index and index % _ROWS_PER_TURN == 0:
                    await asyncio.sleep(0)
                await _row_runs_at_once(
                    session,
                    tenant_id,
                    row,
                    before=before,
                    after=after,
                    rules=rules,
                    include_service_agent=include_service_agent,
                    personal_out=personal_out,
                    service_out=service_out,
                )
    _log.info(
        "policy_card_planned",
        tenant_id=str(tenant_id),
        operations=len(rows),
        runs_at_once=sum(len(items) for items in personal_out.values()),
        service_agent_runs_at_once=sum(len(items) for items in service_out.values()),
    )
    for items in personal_out.values():
        items.sort(key=lambda item: (item["connector_id"], item["op_id"]))
    for items in service_out.values():
        items.sort(key=lambda item: (item["connector_id"], item["op_id"]))
    return personal_out, service_out


async def _row_runs_at_once(
    session: AsyncSession,
    tenant_id: uuid.UUID,
    row: EndpointDescriptor,
    *,
    before: PolicyDocuments,
    after: PolicyDocuments,
    rules: list[AgentRule],
    include_service_agent: bool,
    personal_out: dict[str, list[dict[str, str]]],
    service_out: dict[str, list[dict[str, str]]],
) -> None:
    """Add *row* to each role's list where it starts to run at once."""
    connector_id = connector_id_of(row)
    personal_level = await call_level(tenant_id, row, None, machine=False, session=session)
    for role in RULE_ROLES:
        facts = CallFacts(
            operator=_personal_agent(tenant_id, role),
            descriptor=row,
            target=None,
            connector_id=connector_id,
            decide_only=True,
            documents=after,
            level=personal_level,
        )
        planned = await _card_answer(facts)
        if planned is None or await _card_answer(replace(facts, documents=before)):
            continue
        rule = rule_for(rules, role, connector_id, caller="personal_agent")
        item = {
            "connector_id": connector_id,
            "op_id": row.op_id,
            "risk": personal_level.level,
            "rule": rule_ref(rule) if rule is not None else "",
        }
        if planned == _ORDINARY_REALM:
            item["note"] = PROTECTED_REALM_NOTE
        personal_out[role].append(item)

    if include_service_agent:
        service_level = await call_level(tenant_id, row, None, machine=True, session=session)
        for role in RULE_ROLES:
            facts = CallFacts(
                operator=_service_agent(tenant_id, role),
                descriptor=row,
                target=None,
                connector_id=connector_id,
                decide_only=True,
                documents=after,
                level=service_level,
            )
            planned = await _card_answer(facts)
            if planned is None or await _card_answer(replace(facts, documents=before)):
                continue
            rule = rule_for(rules, role, connector_id, caller="service_agent")
            item = {
                "connector_id": connector_id,
                "op_id": row.op_id,
                "risk": service_level.level,
                "rule": rule_ref(rule) if rule is not None else "",
            }
            if planned == _ORDINARY_REALM:
                item["note"] = PROTECTED_REALM_NOTE
            service_out[role].append(item)


async def _card_answer(facts: CallFacts) -> str | None:
    """How the card counts the gate's answer: ``"runs"``, :data:`_ORDINARY_REALM` or ``None``.

    :data:`_ORDINARY_REALM` when the policy lets the call run and only the
    gate's realm check makes it wait
    (:data:`~meho_backplane.operations.decide_call.REALM_RULE`). ``None`` when
    it does not run.
    """
    from meho_backplane.operations._validate import gate_decision

    decision = await gate_decision(facts)
    if decision.verdict is PermissionVerdict.AUTO_EXECUTE:
        return "runs"
    if decision.verdict is PermissionVerdict.NEEDS_APPROVAL and decision.rule == REALM_RULE:
        return _ORDINARY_REALM
    return None


async def _tenants_above_limit(
    session: AsyncSession, limits: dict[str, str]
) -> list[dict[str, Any]]:
    rows = await session.execute(select(TenantPolicy).where(TenantPolicy.tenant_id.is_not(None)))
    found: list[dict[str, Any]] = []
    for row in rows.scalars():
        sentences = rules_above_limits(row.document, limits, place=f"tenant {row.tenant_id}:agents")
        if sentences:
            found.append({"tenant_id": str(row.tenant_id), "entries": sentences})
    found.sort(key=lambda item: str(item["tenant_id"]))
    return found


def _has_service_agent_rules(before: dict[str, Any] | None, document: dict[str, Any]) -> bool:
    for doc in (before, document):
        for rule in rules_from_document(doc):
            if rule.caller == "service_agent":
                return True
    return False


async def agents_plan(
    session: AsyncSession,
    *,
    scope: Scope,
    tenant_id: uuid.UUID | None,
    before: dict[str, Any] | None,
    document: dict[str, Any],
    install_document: dict[str, Any] | None,
    custom_policy: bool,
    runs_at_once: bool = True,
) -> tuple[dict[str, Any], list[str]]:
    """The diff sections and the warnings of the agent rules.

    *document* is the planned document, without mistakes; *before* is the
    stored one of the same scope, and *install_document* the install's
    stored file. A tenant's plan shows the rules added, changed and removed
    (``agents``), what starts to run at once for personal agents
    (``runs_at_once``), and what starts to run at once for service agents
    (``service_agent_runs_at_once``, when service-agent rules are present or
    affected). An install's plan lists tenants whose stored ``personal_agent``
    or ``service_agent`` rules exceed a lowered outer limit.

    With *runs_at_once* off (a check that shows no diff) the run lists are
    not worked out; the warnings stay the same.
    """
    if scope == "install" and not custom_policy:
        return {}, []
    if scope == "install":
        limits = {caller: agent_limit(document, caller) for caller in RULE_CALLERS}
        found = await _tenants_above_limit(session, limits)
        warnings = [
            f"Tenant {item['tenant_id']}: {sentence}"
            for item in found
            for sentence in item["entries"]
        ]
        return ({"agents_above_limit": found} if found else {}), warnings
    diff = agents_diff(before, document)
    if tenant_id is None or not runs_at_once or not (diff or _approvals_change(before, document)):
        return diff, []
    # Imported here: the plan service imports this module.
    from meho_backplane.policy.service import builtin_install_document

    install = builtin_install_document() if install_document is None else install_document
    include_service = _has_service_agent_rules(before, document)
    personal_runs, service_runs_at_once = await _runs_at_once(
        session,
        tenant_id,
        before=PolicyDocuments(install, before),
        after=PolicyDocuments(install, document),
        rules=rules_from_document(document),
        include_service_agent=include_service,
    )
    if diff or any(personal_runs.values()):
        diff["runs_at_once"] = personal_runs
    if include_service or any(service_runs_at_once.values()):
        diff["service_agent_runs_at_once"] = service_runs_at_once
    if any(personal_runs.values()) or any(service_runs_at_once.values()):
        diff["runs_at_once_note"] = NO_TARGET_NOTE
    return diff, []


def _approvals_change(before: dict[str, Any] | None, document: dict[str, Any]) -> bool:
    """True when the file adds, changes or removes an entry of its ``approvals`` part.

    A file whose part can be read where the stored one cannot (or the other
    way) changes it too: every call waits while it cannot be read.
    """
    if bool(not_readable_in(None, before)) != bool(not_readable_in(None, document)):
        return True
    changes = approvals_diff(before, document).get("approvals") or {}
    return any(changes.get(key) for key in ("added", "changed", "removed"))
