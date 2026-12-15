# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The one list of test files that get the view of the whole tenant by default.

A target read needs a bound view (``meho_backplane/targets/caller_view.py``).
In MEHO every entrance binds one. A test file on this list calls the
resolver, or code that calls it, without any entrance, so the
``conftest.py`` fixture ``_target_view_of_listed_test_files`` binds the
view of the whole tenant for each of its tests. Every other test file
gets no default view: a test through ``call_operation``,
``preview_operation``, an HTTP route or an MCP route fails when its
entrance binds no view. ``tests/cross/test_target_view_test_default.py``
keeps this list from growing by habit.
"""

from __future__ import annotations

from typing import Final

#: Test files that read targets with no entrance; each of their tests reads as the whole tenant.
NO_ENTRANCE_FILES: Final[frozenset[str]] = frozenset(
    {
        "tests/test_agent_connector_list_hidden_targets.py",
        "tests/test_agent_connector_list_targets.py",
        "tests/test_approve_rule_run_approvals.py",
        "tests/test_checks_findings.py",
        "tests/test_custom_policy_run_steps_login_realm.py",
        "tests/test_keycloak_admin_realm_every_write.py",
        "tests/test_keycloak_login_realm_every_write.py",
        "tests/test_keycloak_login_realm_grants_and_password_sink.py",
        "tests/test_keycloak_managed_realm_check.py",
        "tests/test_keycloak_platform_admin_facts_agent_view.py",
        "tests/test_policy_explain_own_approval_card.py",
        "tests/test_recall.py",
        "tests/test_targets_resolver.py",
    }
)
