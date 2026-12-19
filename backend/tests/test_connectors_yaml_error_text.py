# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""A YAML text that can hold a secret is read with limits and safe errors.

PyYAML's own message quotes the bad line, and ``token: !!int abc`` raises a
``ValueError`` that quotes ``abc``. In a kubeconfig, a ``/wcp/login`` answer
or an RKE2 config file that text can be a token, so the readers say only the
line number, and the YAML error is not kept as the cause either (a logged
traceback would print it). A text with an anchor or alias, or one over
1 MiB, is refused before it can grow into a very large document.
"""

from __future__ import annotations

import traceback

import pytest

from meho_backplane.connectors._shared.yaml_text import (
    MAX_YAML_TEXT_BYTES,
    YamlTextError,
    load_yaml_text,
)
from meho_backplane.connectors.kubernetes.kubeconfig import parse_kubeconfig_yaml
from meho_backplane.connectors.kubernetes.wcp import WcpLoginError, _coerce_kube_config
from meho_backplane.connectors.rke2.ops_read import Rke2ConfigReadError, _parse_config_yaml

#: Made up; must never show in an error, its cause or its traceback.
_CANARY = "madeupYamlCanary4711"

#: Line 4 breaks the YAML with the token on it.
_BROKEN = f"apiVersion: v1\nkind: Config\nusers:\n- user: {{token: {_CANARY}: x}}\n"

#: Values the safe loader cannot convert; it raises ValueError or
#: AttributeError (not a YAMLError) with the value in the message.
_BAD_TAGGED_VALUES = [
    f"token: !!int {_CANARY}\n",
    f"token: !!float {_CANARY}\n",
    f"token: !!timestamp {_CANARY}-02-30\n",
    "token: !!timestamp 2001-02-30\n",
    "token: !!timestamp ''\n",
]

#: Nine levels of ten aliases: a few hundred bytes that stand for 10**9 values.
_ALIAS_BOMB = 'a: &a ["x","x","x","x","x","x","x","x","x","x"]\n' + "".join(
    f"{chr(98 + i)}: &{chr(98 + i)} [{','.join(['*' + chr(97 + i)] * 10)}]\n" for i in range(8)
)


def _all_text(exc: BaseException) -> str:
    return "".join(traceback.format_exception(exc))


def test_kubeconfig_parse_error_names_the_line_only() -> None:
    with pytest.raises(ValueError, match=r"^the kubeconfig is not valid YAML \(line 4\)$") as exc:
        parse_kubeconfig_yaml(_BROKEN)
    assert exc.value.__cause__ is None
    # The reader's own error holds no parser error, so no traceback prints one.
    assert isinstance(exc.value.__context__, YamlTextError)
    assert exc.value.__context__.__context__ is None
    assert _CANARY not in _all_text(exc.value)


def test_kubeconfig_unterminated_quote_names_no_text() -> None:
    with pytest.raises(ValueError, match="the kubeconfig is not valid YAML") as exc:
        parse_kubeconfig_yaml(f"token: '{_CANARY}\n")
    assert _CANARY not in _all_text(exc.value)


@pytest.mark.parametrize("text", _BAD_TAGGED_VALUES)
def test_kubeconfig_value_yaml_cannot_convert_names_no_text(text: str) -> None:
    with pytest.raises(ValueError, match=r"^the kubeconfig is not valid YAML$") as exc:
        parse_kubeconfig_yaml(text)
    assert exc.value.__cause__ is None
    assert _CANARY not in _all_text(exc.value)


def test_kubeconfig_empty_text_is_not_a_mapping() -> None:
    with pytest.raises(ValueError, match="must parse to a mapping, got NoneType"):
        parse_kubeconfig_yaml("")


def test_wcp_kube_config_parse_error_names_the_line_only() -> None:
    with pytest.raises(WcpLoginError, match=r"is not valid YAML \(line 4\)$") as exc:
        _coerce_kube_config(_BROKEN)
    assert exc.value.__cause__ is None
    assert _CANARY not in _all_text(exc.value)


@pytest.mark.parametrize("text", _BAD_TAGGED_VALUES)
def test_wcp_kube_config_value_yaml_cannot_convert_names_no_text(text: str) -> None:
    with pytest.raises(WcpLoginError, match="is not valid YAML") as exc:
        _coerce_kube_config(text)
    assert exc.value.__cause__ is None
    assert _CANARY not in _all_text(exc.value)


def test_wcp_kube_config_not_a_mapping_still_refused() -> None:
    with pytest.raises(WcpLoginError, match="not a kubeconfig mapping"):
        _coerce_kube_config("- a list\n")


@pytest.mark.parametrize("text", _BAD_TAGGED_VALUES)
def test_rke2_config_value_yaml_cannot_convert_names_no_text(text: str) -> None:
    with pytest.raises(Rke2ConfigReadError, match="is not valid YAML") as exc:
        _parse_config_yaml(text, "/etc/rancher/rke2/config.yaml")
    assert _CANARY not in _all_text(exc.value)


def test_alias_bomb_is_refused_at_its_first_anchor() -> None:
    assert len(_ALIAS_BOMB) < 1000
    with pytest.raises(YamlTextError, match=r"anchor or alias \(line 1\)"):
        load_yaml_text(_ALIAS_BOMB)
    with pytest.raises(ValueError, match="the kubeconfig holds a YAML anchor or alias"):
        parse_kubeconfig_yaml(_ALIAS_BOMB)
    with pytest.raises(WcpLoginError, match="holds a YAML anchor or alias"):
        _coerce_kube_config(_ALIAS_BOMB)
    with pytest.raises(Rke2ConfigReadError, match="holds a YAML anchor or alias"):
        _parse_config_yaml(_ALIAS_BOMB, "/etc/rancher/rke2/config.yaml")


def test_alias_alone_is_refused_with_its_line() -> None:
    text = f"token: {_CANARY}\nagent-token: *t\n"
    with pytest.raises(YamlTextError, match=r"anchor or alias \(line 2\)") as exc:
        load_yaml_text(text)
    assert _CANARY not in _all_text(exc.value)


@pytest.mark.parametrize("extra", [0, 1])
def test_text_over_one_mib_is_refused_and_at_the_limit_is_read(extra: int) -> None:
    text = "a: " + "x" * (MAX_YAML_TEXT_BYTES - 3 + extra)
    if extra:
        with pytest.raises(YamlTextError, match="is larger than 1 MiB"):
            load_yaml_text(text)
    else:
        assert load_yaml_text(text) == (True, {"a": "x" * (MAX_YAML_TEXT_BYTES - 3)})


def test_text_over_one_mib_counts_utf8_bytes_not_letters() -> None:
    text = "a: " + "ü" * (MAX_YAML_TEXT_BYTES // 2)  # fewer letters than bytes
    assert len(text) < MAX_YAML_TEXT_BYTES
    with pytest.raises(YamlTextError, match="is larger than 1 MiB"):
        load_yaml_text(text)


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("", (False, None)),
        ("# only a comment\n", (False, None)),
        ("~\n", (True, None)),
        ("a: 1\n", (True, {"a": 1})),
    ],
)
def test_load_yaml_text_edge_inputs(text: str, expected: tuple[bool, object]) -> None:
    assert load_yaml_text(text) == expected


def test_deep_nesting_is_refused_with_no_text() -> None:
    text = "[" * 100_000 + _CANARY + "]" * 100_000
    with pytest.raises(YamlTextError, match="is not valid YAML") as exc:
        load_yaml_text(text)
    assert _CANARY not in _all_text(exc.value)
