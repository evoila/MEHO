# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""A YAML parse error names the line, never the text on it.

PyYAML's own message quotes the bad line. In a kubeconfig or a
``/wcp/login`` answer that line can hold a token, so the kubeconfig
reader and the WCP login say only the line number, and the YAML error
is not kept as the cause either (a logged traceback would print it).
"""

from __future__ import annotations

import traceback

import pytest
import yaml

from meho_backplane.connectors._shared.yaml_error_line import yaml_error_line
from meho_backplane.connectors.kubernetes.kubeconfig import parse_kubeconfig_yaml
from meho_backplane.connectors.kubernetes.wcp import WcpLoginError, _coerce_kube_config

#: Made up; must never show in an error, its cause or its traceback.
_CANARY = "madeupYamlCanary4711"

#: Line 4 breaks the YAML with the token on it.
_BROKEN = f"apiVersion: v1\nkind: Config\nusers:\n- user: {{token: {_CANARY}: x}}\n"


def _all_text(exc: BaseException) -> str:
    return "".join(traceback.format_exception(exc))


def test_kubeconfig_parse_error_names_the_line_only() -> None:
    with pytest.raises(ValueError, match=r"^kubeconfig YAML failed to parse \(line 4\)$") as exc:
        parse_kubeconfig_yaml(_BROKEN)
    assert exc.value.__cause__ is None
    assert _CANARY not in _all_text(exc.value)


def test_kubeconfig_unterminated_quote_names_no_text() -> None:
    with pytest.raises(ValueError, match="kubeconfig YAML failed to parse") as exc:
        parse_kubeconfig_yaml(f"token: '{_CANARY}\n")
    assert _CANARY not in _all_text(exc.value)


def test_wcp_kube_config_parse_error_names_the_line_only() -> None:
    with pytest.raises(WcpLoginError, match=r"failed to parse as YAML \(line 4\)$") as exc:
        _coerce_kube_config(_BROKEN)
    assert exc.value.__cause__ is None
    assert _CANARY not in _all_text(exc.value)


def test_wcp_kube_config_not_a_mapping_still_refused() -> None:
    with pytest.raises(WcpLoginError, match="not a kubeconfig mapping"):
        _coerce_kube_config("- a list\n")


def test_yaml_error_line_without_a_mark_is_empty() -> None:
    assert yaml_error_line(yaml.YAMLError("no mark")) == ""
    assert yaml_error_line(ValueError("not yaml")) == ""
