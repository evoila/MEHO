# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The ``agents`` part of a tenant's policy file: rules for agents.

A personal agent is a person's own login used by a tool (the command line,
REST, MCP), not from the web console and not a hosted agent run. A service
agent is an agent login, a service login or a hosted agent run. A tenant
admin writes the rules in the tenant's file::

    agents:
      - name: admins-assistant
        caller: personal_agent            # personal_agent or service_agent
        roles: [Admin]                    # Reader, Operator, Admin
        up_to: dangerous                  # safe, caution or dangerous
        connectors: [vmware-rest-9.0]     # optional

The part is accepted on every install.

* The install's file never holds ``agents``: it sets only the outer limits
  (:mod:`meho_backplane.policy.limits`).
* ``caller: person`` is refused: a person in the web console has no rules.
* ``up_to: destructive`` is refused: a ``destructive`` operation always
  waits for a person.
* A rule whose ``up_to`` is above the outer limit of its caller
  (:func:`~meho_backplane.policy.limits.agent_limit`) is refused.
* ``rights_changes`` is refused on validate and import: in release 0.50+
  an agent rule never lets an agent run a change of rights without a
  person (risk levels decide instead). Legacy stored files that still
  carry the key remain readable, with ``rights_changes`` ignored.

The policy model evaluates the matching rule per call
(:func:`~meho_backplane.policy.model.cells_for_call`), and the policy gate
decides each call with it. Both the gate and the import card
(:mod:`meho_backplane.policy.agent_rules_plan`) pick the rule of a role
and caller with :func:`rule_for`: a rule that names the connector wins
over a rule without ``connectors``, and between rules that match equally
the stricter one wins (the lower ``up_to``).

A stored part that MEHO cannot read gives no rule.

Pure functions; no database, no settings.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Annotated, Any, Final

import structlog
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator

from meho_backplane.instance_settings.schema import format_validation_errors
from meho_backplane.policy.classification import Scope
from meho_backplane.policy.limits import LIMIT_LEVELS

__all__ = [
    "AGENTS_IN_INSTALL_FILE",
    "ROLE_LIMITS",
    "RULE_CALLERS",
    "RULE_ROLES",
    "AgentRule",
    "agent_rules_mistakes",
    "agents_diff",
    "read_rules_from_document",
    "rule_for",
    "rule_ref",
    "rules_above_limit",
    "rules_above_limits",
    "rules_from_document",
    "stored_agents",
]

#: The roles a rule can name. A platform admin counts as ``Admin``.
RULE_ROLES: Final[tuple[str, ...]] = ("Reader", "Operator", "Admin")

#: How far a personal agent may go by the person's role: as far as the person alone.
ROLE_LIMITS: Final[Mapping[str, str]] = {
    "Reader": "safe",
    "Operator": "caution",
    "Admin": "dangerous",
}

#: The callers a rule can be for.
RULE_CALLERS: Final[tuple[str, ...]] = ("personal_agent", "service_agent")

_NAME_RE: Final[re.Pattern[str]] = re.compile(r"^[a-z][a-z0-9_-]{0,62}$")

#: The refusal of ``agents`` in the install's file.
AGENTS_IN_INSTALL_FILE: Final[str] = (
    "`agents` belongs to a tenant's policy file. The install's file sets only the outer "
    "limits (`limits`); each tenant admin sets the rules of the tenant inside them."
)

_log = structlog.get_logger(__name__)


class PolicyAgentRule(BaseModel):
    """``agents[]``: one rule for personal agents or service agents."""

    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)

    name: str
    caller: str
    roles: list[str] = Field(min_length=1, max_length=len(RULE_ROLES))
    up_to: str
    connectors: list[Annotated[str, Field(min_length=1, max_length=200)]] | None = Field(
        default=None, min_length=1, max_length=200
    )
    rights_changes: str | None = None

    @field_validator("name")
    @classmethod
    def _name_fits(cls, value: str) -> str:
        if not _NAME_RE.match(value):
            raise ValueError(
                "is not a rule name: use 1 to 63 lower case letters, digits, - and _, "
                "starting with a letter"
            )
        return value

    @field_validator("caller")
    @classmethod
    def _known_caller(cls, value: str) -> str:
        if value == "person":
            raise ValueError(
                "is `person`, which has no rules: a person in the web console runs caution "
                "at once and waits at dangerous. Use personal_agent or service_agent"
            )
        if value not in RULE_CALLERS:
            raise ValueError("is not a kind of caller; use personal_agent or service_agent")
        return value

    @field_validator("roles")
    @classmethod
    def _known_roles(cls, value: list[str]) -> list[str]:
        if any(role not in RULE_ROLES for role in value):
            raise ValueError(
                "names a role that does not exist; use "
                + ", ".join(RULE_ROLES)
                + " (a platform admin counts as Admin)"
            )
        if len(set(value)) != len(value):
            raise ValueError("names a role twice")
        return value

    @field_validator("up_to")
    @classmethod
    def _known_level(cls, value: str) -> str:
        if value == "destructive":
            raise ValueError(
                "is destructive. A destructive operation always waits for a person, and no "
                "rule lets it run; use caution or dangerous"
            )
        if value not in LIMIT_LEVELS:
            raise ValueError(
                "is not a level a rule can allow; use safe, caution or dangerous. "
                "A destructive operation always waits"
            )
        return value

    @field_validator("connectors")
    @classmethod
    def _connectors_once(cls, value: list[str] | None) -> list[str] | None:
        if value is not None and len(set(value)) != len(value):
            raise ValueError("names a connector twice")
        return value

    @field_validator("rights_changes")
    @classmethod
    def _known_rights_changes(cls, value: str | None) -> str | None:
        if value is not None and value != "allow":
            raise ValueError("is not a value it can have; use allow, or leave the key out")
        return value

    @model_validator(mode="after")
    def _rights_need_connectors(self) -> PolicyAgentRule:
        if self.rights_changes is not None and self.connectors is None:
            raise ValueError(
                "`rights_changes` needs `connectors`: a rule without connectors never "
                "allows changes of rights"
            )
        return self


@dataclass(frozen=True)
class AgentRule:
    """One readable rule. ``connectors`` is empty for a rule of every connector."""

    name: str
    roles: frozenset[str]
    up_to: str
    connectors: frozenset[str]
    rights_changes: bool
    caller: str = "personal_agent"


def rule_ref(rule: AgentRule) -> str:
    """The rule id that names *rule* in a plan, an explain answer or an audit row."""
    return f"tenant_rule:{rule.name}"


def _parse(raw: Any) -> tuple[list[PolicyAgentRule], list[str]]:
    """The rules of *raw* (the value of ``agents``) and one sentence per mistake."""
    if raw is None:
        return [], []
    if not isinstance(raw, list):
        return [], ["`agents` must be a list of rules."]
    rules: list[PolicyAgentRule] = []
    mistakes: list[str] = []
    for index, item in enumerate(raw):
        try:
            rules.append(PolicyAgentRule.model_validate(item))
        except ValidationError as exc:
            mistakes.extend(format_validation_errors(exc, ("agents", index)))
    if mistakes:
        return [], mistakes
    seen: dict[str, int] = {}
    for index, rule in enumerate(rules):
        if rule.name in seen:
            mistakes.append(
                f"`agents[{index}].name` repeats `agents[{seen[rule.name]}]`; give each "
                "rule its own name."
            )
        else:
            seen[rule.name] = index
    return ([], mistakes) if mistakes else (rules, [])


def stored_agents(raw: Any) -> Any:
    """The stored form of the value of ``agents``: only the keys that are set.

    A value with a mistake stays as written; :func:`agent_rules_mistakes`
    refuses it before anything is stored. ``null`` is stored as ``[]``, so
    the checks still see the key.
    """
    rules, mistakes = _parse(raw)
    if mistakes:
        return raw
    return [rule.model_dump(exclude_none=True) for rule in rules]


def agent_rules_mistakes(
    document: Mapping[str, Any], *, scope: Scope, limits: Mapping[str, str]
) -> list[str]:
    """The mistakes of the ``agents`` part of *document*, a valid file's stored form.

    *limits* holds the outer limit of each caller
    (:func:`~meho_backplane.policy.limits.agent_limit`). The check reads
    whether the file has the key ``agents``, not whether the part has a
    value.
    """
    if "agents" not in document:
        return []
    if scope == "install":
        return [AGENTS_IN_INSTALL_FILE]
    raw_agents = document["agents"]
    if isinstance(raw_agents, list):
        rc_mistakes = [
            f"`agents[{index}].rights_changes` is no longer allowed: an agent rule "
            "never lets an agent run a change of rights without a person. Remove the "
            "key; risk levels decide instead."
            for index, item in enumerate(raw_agents)
            if isinstance(item, Mapping) and item.get("rights_changes") is not None
        ]
        if rc_mistakes:
            return rc_mistakes
    rules, mistakes = _parse(raw_agents)
    if mistakes:
        return mistakes
    return [
        f"`agents[{index}].up_to` is above the outer limit for {_KIND_NAMES[rule.caller]}: "
        f"the rule `{rule.name}` allows {rule.up_to}, the limit is {limits[rule.caller]}. "
        "Only a platform admin raises the limit, in the install's policy file."
        for index, rule in enumerate(rules)
        if LIMIT_LEVELS.index(rule.up_to) > LIMIT_LEVELS.index(limits[rule.caller])
    ]


#: The plain name of each caller of a rule.
_KIND_NAMES: Final[Mapping[str, str]] = {
    "personal_agent": "personal agents",
    "service_agent": "service agents",
}


def _readable(rule: PolicyAgentRule) -> AgentRule:
    return AgentRule(
        name=rule.name,
        roles=frozenset(rule.roles),
        up_to=rule.up_to,
        connectors=frozenset(rule.connectors or ()),
        rights_changes=False,
        caller=rule.caller,
    )


def read_rules_from_document(
    document: Any, *, place: str = "tenant:agents"
) -> tuple[list[AgentRule], list[str]]:
    """Return ``(rules, mistakes)`` for a stored tenant *document*.

    When the stored ``agents`` part (or the document itself) cannot be read,
    returns ``([], mistakes)`` and logs one warning naming *place* so callers
    can fail closed and surface an explicit error instead of treating corrupt
    data as "no rules configured".
    """
    if document is None:
        return [], []
    if not isinstance(document, Mapping):
        mistakes = ["Stored tenant policy document is not a mapping."]
        _log.warning(
            "policy_agent_rules_not_readable",
            place=place,
            message=(
                f"MEHO cannot read the stored rules at {place}, so no rule counts. "
                "Import the tenant's policy file again."
            ),
        )
        return [], mistakes
    raw = document.get("agents")
    rules, mistakes = _parse(raw)
    if mistakes:
        _log.warning(
            "policy_agent_rules_not_readable",
            place=place,
            message=(
                f"MEHO cannot read the stored rules at {place}, so no rule counts. "
                "Import the tenant's policy file again."
            ),
        )
        return [], mistakes
    return [_readable(rule) for rule in rules], []


def rules_from_document(document: Any, *, place: str = "tenant:agents") -> list[AgentRule]:
    """The rules of a stored tenant *document*. A part MEHO cannot read gives no rule.

    Such a part gets one warning that names *place*. The outer limit is
    not applied here: :func:`allowed_level` applies it.
    """
    rules, _mistakes = read_rules_from_document(document, place=place)
    return rules


def _strictness(rule: AgentRule) -> tuple[int, bool]:
    return LIMIT_LEVELS.index(rule.up_to), rule.rights_changes


def rule_for(
    rules: Iterable[AgentRule],
    role: str,
    connector_id: str,
    *,
    caller: str = "personal_agent",
) -> AgentRule | None:
    """The rule that counts for *caller* of *role* calling *connector_id*.

    A Platform Admin counts as ``Admin``. Fails closed (returns ``None``)
    when *connector_id* is missing or blank so an unknown connector never
    bypasses a stricter connector-scoped rule. Otherwise a rule that names
    the connector wins over a rule without ``connectors``, and between
    rules that match equally the stricter one wins (lower ``up_to``).
    """
    conn = connector_id.strip() if isinstance(connector_id, str) else ""
    if not conn:
        return None
    effective_role = "Admin" if role == "Platform Admin" else role
    of_role = [rule for rule in rules if effective_role in rule.roles and rule.caller == caller]
    named = [rule for rule in of_role if conn in rule.connectors]
    candidates = named or [rule for rule in of_role if not rule.connectors]
    return min(candidates, key=_strictness, default=None)


def rules_above_limit(
    document: Any, limit: str, *, place: str, caller: str = "personal_agent"
) -> list[str]:
    """One sentence for each stored rule of *caller* in *document* whose ``up_to`` is above *limit*.

    A stored part MEHO cannot read gets one sentence that says no rule counts.
    """
    return rules_above_limits(document, {caller: limit}, place=place)


def rules_above_limits(document: Any, limits: Mapping[str, str], *, place: str) -> list[str]:
    """One sentence per stored rule in *document* whose ``up_to`` exceeds ``limits[rule.caller]``.

    Checks every caller present in *limits* in one pass so an unreadable stored
    part emits only one warning sentence.
    """
    raw = document.get("agents") if isinstance(document, Mapping) else None
    rules, mistakes = _parse(raw)
    if mistakes:
        return [f"The stored rules at {place} are not valid, so no rule counts."]
    return [
        f"`agents[{index}]` (`{rule.name}`) allows {rule.up_to}, above the new limit "
        f"{limits[rule.caller]}. The rule counts only up to the new limit."
        for index, rule in enumerate(rules)
        if rule.caller in limits
        and LIMIT_LEVELS.index(rule.up_to) > LIMIT_LEVELS.index(limits[rule.caller])
    ]


def _rule_key(item: Any) -> str:
    """The name of a stored rule; its whole text when the name is not text."""
    name = item.get("name") if isinstance(item, Mapping) else None
    if isinstance(name, str) and name:
        return name
    return json.dumps(["not-valid", item], sort_keys=True, default=str)


def _rules_by_name(raw: Any) -> dict[str, Any]:
    items = raw if isinstance(raw, list) else []
    return {_rule_key(item): item for item in items}


def agents_diff(before: Any, after: Any) -> dict[str, Any]:
    """The ``agents`` part of the import diff: added, changed and removed rules, by name.

    It is ``{}`` when neither side has a rule, so the diff of a policy
    without rules has no ``agents`` section. A stored rule that is not a
    mapping, or whose ``name`` is not text, keys on its whole text: the
    import shows it as removed.
    """
    old = _rules_by_name(before.get("agents") if isinstance(before, Mapping) else None)
    new = _rules_by_name(after.get("agents") if isinstance(after, Mapping) else None)
    if not old and not new:
        return {}
    return {
        "agents": {
            "added": [{"entry": rule} for name, rule in new.items() if name not in old],
            "changed": [
                {"before": old[name], "after": rule}
                for name, rule in new.items()
                if name in old and old[name] != rule
            ],
            "removed": [{"entry": rule} for name, rule in old.items() if name not in new],
        }
    }
