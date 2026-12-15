# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The ``agents`` part of a tenant's policy file: the pure functions.

* The checks: any state of the switch, the install's file, the shape of
  a rule, the two kinds of agent, ``destructive`` refused,
  ``rights_changes`` only with ``connectors``, a repeated name, and a
  rule above the outer limit. Each mistake names its place.
* The stored form, the diff, and a stored part MEHO cannot read.
* How a rule is read: a rule that names the connector wins; between equal
  rules the stricter one wins; the lowest of rule, limit and role counts.
* The per-role list of the operations that start to run at once.
"""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any

import pytest
import structlog

from meho_backplane.policy.agent_rules import (
    AGENTS_IN_INSTALL_FILE,
    AgentRule,
    agent_rules_mistakes,
    agents_diff,
    rule_for,
    rules_above_limit,
    rules_above_limits,
    rules_from_document,
)
from meho_backplane.policy.document import canonical_sha256, document_of, parse_policy_file
from meho_backplane.settings import get_settings

_RULE = "  - {name: helper, caller: personal_agent, roles: [Admin], up_to: dangerous}\n"


@pytest.fixture(autouse=True)
def _settings_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", "https://keycloak.test/realms/meho")
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", "meho-backplane")
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


def _document(agents: str) -> dict[str, Any]:
    parsed = parse_policy_file(f"policy: v1\nagents:\n{agents}".encode())
    assert parsed.model is not None, parsed.mistakes
    return document_of(parsed.model)


def _limits(limit: str) -> dict[str, str]:
    return {"personal_agent": limit, "service_agent": limit}


def _mistakes(agents: str, *, limit: str = "dangerous", scope: Any = "tenant") -> list[str]:
    return agent_rules_mistakes(_document(agents), scope=scope, limits=_limits(limit))


def _rule(name: str = "r", **kwargs: Any) -> AgentRule:
    values: dict[str, Any] = {
        "roles": frozenset({"Admin"}),
        "up_to": "dangerous",
        "connectors": frozenset(),
        "rights_changes": False,
    }
    values.update(kwargs)
    return AgentRule(name=name, **values)


# ---------------------------------------------------------------------------
# The checks
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("part", ["agents: []", "agents: null", f"agents:\n{_RULE}"])
def test_agents_is_accepted_with_any_state_of_the_switch(part: str) -> None:
    parsed = parse_policy_file(f"policy: v1\n{part}\n".encode())
    assert parsed.mistakes == []
    assert parsed.model is not None
    assert (
        agent_rules_mistakes(document_of(parsed.model), scope="tenant", limits=_limits("dangerous"))
        == []
    )


def test_the_install_file_never_holds_agents() -> None:
    assert _mistakes(_RULE, scope="install") == [AGENTS_IN_INSTALL_FILE]


def test_a_valid_rule_has_no_mistake_and_is_stored_with_only_the_keys_set() -> None:
    document = _document(
        "  - name: helper\n    caller: personal_agent\n    roles: [Admin, Operator]\n"
        "    up_to: caution\n    connectors: [c-1]\n"
    )
    assert _mistakes(_RULE) == []
    assert document["agents"] == [
        {
            "name": "helper",
            "caller": "personal_agent",
            "roles": ["Admin", "Operator"],
            "up_to": "caution",
            "connectors": ["c-1"],
        }
    ]
    assert _document(_RULE)["agents"][0].keys() == {"name", "caller", "roles", "up_to"}


def test_rights_changes_allow_is_refused_on_import_but_readable_when_legacy_stored() -> None:
    agents = (
        "  - {name: legacy, caller: personal_agent, roles: [Admin], up_to: caution, "
        "connectors: [c-1], rights_changes: allow}\n"
    )
    assert _mistakes(agents) == [
        "`agents[0].rights_changes` is no longer allowed: an agent rule never lets an "
        "agent run a change of rights without a person. Remove the key; risk levels "
        "decide instead."
    ]
    (rule,) = rules_from_document(_document(agents))
    assert rule.name == "legacy"
    assert rule.rights_changes is False


def test_a_person_has_no_rules() -> None:
    (mistake,) = _mistakes("  - {name: r, caller: person, roles: [Admin], up_to: safe}\n")
    assert mistake.startswith("`agents[0].caller` is `person`, which has no rules")


def test_a_service_agent_rule_at_dangerous_is_accepted_and_exported() -> None:
    agents = "  - {name: robots, caller: service_agent, roles: [Admin], up_to: dangerous}\n"
    assert _mistakes(agents) == []
    assert _document(agents)["agents"] == [
        {"name": "robots", "caller": "service_agent", "roles": ["Admin"], "up_to": "dangerous"}
    ]
    (rule,) = rules_from_document(_document(agents))
    assert rule.caller == "service_agent"


def test_each_kind_of_agent_has_its_own_outer_limit() -> None:
    agents = "  - {name: robots, caller: service_agent, roles: [Admin], up_to: caution}\n"
    document = _document(agents)
    limits = {"personal_agent": "dangerous", "service_agent": "safe"}
    assert agent_rules_mistakes(document, scope="tenant", limits=limits) == [
        "`agents[0].up_to` is above the outer limit for service agents: the rule `robots` "
        "allows caution, the limit is safe. Only a platform admin raises the limit, in the "
        "install's policy file."
    ]


@pytest.mark.parametrize(
    ("rule", "mistake"),
    [
        (
            "{name: r, caller: robot, roles: [Admin], up_to: safe}",
            "`agents[0].caller` is not a kind of caller; use personal_agent or service_agent.",
        ),
        (
            "{name: r, caller: personal_agent, roles: [Owner], up_to: safe}",
            "`agents[0].roles`: names a role that does not exist; use Reader, Operator, "
            "Admin (a platform admin counts as Admin).",
        ),
        (
            "{name: r, caller: personal_agent, roles: [Admin, Admin], up_to: safe}",
            "`agents[0].roles`: names a role twice.",
        ),
        (
            "{name: r, caller: personal_agent, roles: [Admin], up_to: destructive}",
            "`agents[0].up_to` is destructive. A destructive operation always waits for a "
            "person, and no rule lets it run; use caution or dangerous.",
        ),
        (
            "{name: r, caller: personal_agent, roles: [Admin], up_to: safe, rights_changes: allow}",
            "`agents[0].rights_changes` is no longer allowed: an agent rule never lets an "
            "agent run a change of rights without a person. Remove the key; risk levels "
            "decide instead.",
        ),
        (
            "{name: r, caller: personal_agent, roles: [Admin], up_to: safe, "
            "connectors: [c-1], rights_changes: yes-please}",
            "`agents[0].rights_changes` is no longer allowed: an agent rule never lets an "
            "agent run a change of rights without a person. Remove the key; risk levels "
            "decide instead.",
        ),
        (
            "{name: Not A Name, caller: personal_agent, roles: [Admin], up_to: safe}",
            "`agents[0].name` is not a rule name: use 1 to 63 lower case letters, digits, "
            "- and _, starting with a letter.",
        ),
        (
            "{name: r, caller: personal_agent, roles: [Admin], up_to: safe, colour: red}",
            "`agents[0].colour` is not a known key.",
        ),
    ],
)
def test_a_wrong_rule_is_one_sentence_with_its_place(rule: str, mistake: str) -> None:
    assert _mistakes(f"  - {rule}\n") == [mistake]


def test_a_part_that_is_not_a_list_and_a_repeated_name_are_mistakes() -> None:
    parsed = parse_policy_file(b"policy: v1\nagents: {name: r}\n")
    assert parsed.mistakes == ["`agents` must be a list."]
    stored = {"agents": {"name": "r"}}
    assert agent_rules_mistakes(stored, scope="tenant", limits=_limits("safe")) == [
        "`agents` must be a list of rules."
    ]
    assert _mistakes(_RULE + _RULE) == [
        "`agents[1].name` repeats `agents[0]`; give each rule its own name."
    ]


@pytest.mark.parametrize("form", ["agents: []", "agents: null", "agents:"])
def test_an_empty_part_keeps_the_key_and_means_no_rule(form: str) -> None:
    parsed = parse_policy_file(f"policy: v1\n{form}\n".encode())
    assert parsed.model is not None
    document = document_of(parsed.model)
    assert document["agents"] == []
    assert agent_rules_mistakes(document, scope="tenant", limits=_limits("safe")) == []
    assert canonical_sha256(document) == canonical_sha256({"classifications": []})


@pytest.mark.parametrize(
    ("limit", "count"), [("safe", 2), ("caution", 1), ("dangerous", 0)], ids=str
)
def test_a_rule_above_the_outer_limit_is_refused_with_its_place(limit: str, count: int) -> None:
    agents = (
        "  - {name: low, caller: personal_agent, roles: [Reader], up_to: safe}\n"
        "  - {name: mid, caller: personal_agent, roles: [Operator], up_to: caution}\n"
        "  - {name: high, caller: personal_agent, roles: [Admin], up_to: dangerous}\n"
    )
    mistakes = _mistakes(agents, limit=limit)
    assert len(mistakes) == count
    if count:
        assert mistakes[-1] == (
            "`agents[2].up_to` is above the outer limit for personal agents: the rule `high` "
            f"allows dangerous, the limit is {limit}. Only a platform admin raises the limit, "
            "in the install's policy file."
        )


def test_the_order_of_the_rules_does_not_count() -> None:
    two = "  - {name: b, caller: personal_agent, roles: [Reader], up_to: safe}\n"
    assert canonical_sha256(_document(_RULE + two)) == canonical_sha256(_document(two + _RULE))


# ---------------------------------------------------------------------------
# Stored rules, the diff
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "stored",
    [
        "example-value-7",
        ["example-value-7"],
        [{"name": "r", "caller": "person", "roles": ["Admin"], "up_to": "safe"}],
        [{"name": "r", "caller": "personal_agent", "roles": ["Admin"], "up_to": "destructive"}],
    ],
)
def test_a_stored_part_that_cannot_be_read_gives_no_rule(stored: Any) -> None:
    with structlog.testing.capture_logs() as logs:
        rules = rules_from_document({"agents": stored})
    assert rules == []
    (warning,) = [e for e in logs if e["event"] == "policy_agent_rules_not_readable"]
    assert warning["place"] == "tenant:agents"
    assert "example-value-7" not in str(logs)
    assert rules_above_limit({"agents": stored}, "safe", place="tenant t:agents") == [
        "The stored rules at tenant t:agents are not valid, so no rule counts."
    ]


def test_no_stored_part_gives_no_rule_without_a_warning() -> None:
    with structlog.testing.capture_logs() as logs:
        assert rules_from_document({"classifications": []}) == []
        assert rules_from_document(None) == []
    assert logs == []


def test_the_diff_shows_added_changed_and_removed_rules_by_name() -> None:
    old = {"agents": [{"name": "a", "up_to": "safe"}, {"name": "b", "up_to": "safe"}]}
    new = {"agents": [{"name": "a", "up_to": "caution"}, {"name": "c", "up_to": "safe"}]}
    assert agents_diff(old, new) == {
        "agents": {
            "added": [{"entry": {"name": "c", "up_to": "safe"}}],
            "changed": [{"before": {"name": "a", "up_to": "safe"}, "after": new["agents"][0]}],
            "removed": [{"entry": {"name": "b", "up_to": "safe"}}],
        }
    }
    assert agents_diff({}, {"agents": []}) == {}
    assert agents_diff(None, {}) == {}


# ---------------------------------------------------------------------------
# How a rule is read
# ---------------------------------------------------------------------------


def test_a_rule_that_names_the_connector_wins() -> None:
    wide = _rule("wide", up_to="safe")
    named = _rule("named", up_to="dangerous", connectors=frozenset({"c-1"}))
    assert rule_for([wide, named], "Admin", "c-1") == named
    assert rule_for([wide, named], "Admin", "c-2") == wide
    assert rule_for([named], "Admin", "c-2") is None
    assert rule_for([wide], "Reader", "c-1") is None


def test_between_equal_rules_the_stricter_one_wins() -> None:
    low = _rule("low", up_to="caution", connectors=frozenset({"c-1"}))
    high = _rule("high", up_to="dangerous", connectors=frozenset({"c-1"}))
    rights = _rule("rights", up_to="caution", connectors=frozenset({"c-1"}), rights_changes=True)
    assert rule_for([high, low], "Admin", "c-1") == low
    assert rule_for([rights, low], "Admin", "c-1") == low
    assert rule_for([rights, high], "Admin", "c-1") == rights


def test_rule_for_matches_service_agent_and_platform_admin() -> None:
    svc = _rule(
        "svc", caller="service_agent", roles=frozenset({"Admin"}), connectors=frozenset({"c-1"})
    )
    personal = _rule(
        "pers", caller="personal_agent", roles=frozenset({"Admin"}), connectors=frozenset({"c-1"})
    )
    assert rule_for([svc, personal], "Platform Admin", "c-1", caller="service_agent") == svc
    assert rule_for([svc, personal], "Platform Admin", "c-1", caller="personal_agent") == personal
    assert rule_for([svc], "Admin", "", caller="service_agent") is None
    assert rule_for([svc], "Admin", "   ", caller="service_agent") is None
    assert rule_for([svc], "UnknownRole", "c-1", caller="service_agent") is None
    general = _rule("gen", caller="personal_agent", roles=frozenset({"Admin"}), up_to="caution")
    assert rule_for([general], "Admin", "", caller="personal_agent") is None


def test_rules_above_limits_checks_both_personal_and_service_agent() -> None:
    doc = _document(
        "  - {name: pers, caller: personal_agent, roles: [Admin], up_to: dangerous}\n"
        "  - {name: svc, caller: service_agent, roles: [Admin], up_to: dangerous}\n"
    )
    sentences = rules_above_limits(
        doc, {"personal_agent": "dangerous", "service_agent": "caution"}, place="tenant t:agents"
    )
    assert sentences == [
        "`agents[1]` (`svc`) allows dangerous, above the new limit caution. The rule counts only "
        "up to the new limit."
    ]
    corrupt = rules_above_limits(
        {"agents": "bad"},
        {"personal_agent": "safe", "service_agent": "safe"},
        place="tenant t:agents",
    )
    assert corrupt == ["The stored rules at tenant t:agents are not valid, so no rule counts."]
