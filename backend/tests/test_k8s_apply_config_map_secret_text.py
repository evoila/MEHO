# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""A ``k8s.apply`` of a ConfigMap whose file text holds a password keeps it off the request.

The apply goes through the real dispatch to the stored approval request,
over the stand-in Kubernetes API server of
``test_k8s_apply_card_through_dispatch.py``. The ConfigMap holds a JSON file
and a YAML file, each with a made-up password. The stored request holds no
params, and the card shows the file text with the values hidden: on the
console page, the REST view for a person and for an agent, and the MCP
approvals tool. A ConfigMap with no secret-named field is stored as it is.
"""

from __future__ import annotations

import json

import pytest

from tests.test_k8s_apply_card_through_dispatch import (
    _bff_env,
    _console_card,
    _kubernetes_registry,
    _login,
    _park,
    _setup,
    _StandInServer,
    _views,
)

__all__ = ["_bff_env", "_kubernetes_registry"]

_JSON_VALUE = "x1madeupM3"
_YAML_VALUE = "x1madeupN4"
_MANIFEST = (
    "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: app-config, namespace: prod}\n"
    "data:\n"
    '  app.json: |\n    {"db": {"host": "db.prod", "password": "' + _JSON_VALUE + '"}}\n'
    "  app.yaml: |\n    db:\n      host: db.prod\n      dbPassword: " + _YAML_VALUE + "\n"
)
_PLAIN_MANIFEST = (
    "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: app-config, namespace: prod}\n"
    "data:\n  app.ini: |\n    [db]\n    host=db.prod\n"
)


def test_the_password_in_a_config_map_text_is_not_on_the_request(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _setup(monkeypatch, _StandInServer())

    row = _park(_login("person-token"), _MANIFEST)

    assert (row.params, row.execution_handle is not None) == (None, True)
    shown = [json.dumps(row.proposed_effect), _console_card(row)]
    shown += [json.dumps(view) for view in _views(row).values()]
    for text in shown:
        assert _JSON_VALUE not in text
        assert _YAML_VALUE not in text
    assert "db.prod" in _console_card(row)


def test_a_config_map_with_no_secret_named_field_is_stored_as_it_is(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _setup(monkeypatch, _StandInServer())

    row = _park(_login("person-token"), _PLAIN_MANIFEST)

    assert row.params == {"manifest": _PLAIN_MANIFEST}
