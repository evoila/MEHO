# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""What the flight recorder keeps of an Argo CD answer.

When the flight recorder is on, it keeps each answer from argocd-server in
the trace (the record of one call, for debugging). An Application source
holds free-form values that a person types in, and any of them can be a
password under a plain name. So the connector's ``trace_response_body``
hands the trace Argo CD's JSON with these values replaced by
:data:`LEFT_OUT`:

* ``helm``: ``values``, ``valuesObject`` and the ``value`` of each entry in
  ``parameters``;
* ``plugin``: the ``value`` of each entry in ``env``, and the ``string``,
  ``array`` and ``map`` of each entry in ``parameters``;
* ``kustomize``: the ``patch`` of each entry in ``patches``;
* ``jsonnet``: the ``value`` of each entry in ``extVars`` and ``tlas``.

An answer about clusters or repositories can hold a client private key:
the ``keyData`` of a ``tlsClientConfig`` (``Cluster.config``) and the
``tlsClientCertKey`` of a repository. Their names do not look secret to the
shared filter, and the key is base64 text with no PEM header to find, so
the mask replaces them by :data:`LEFT_OUT` too, wherever they appear. A
``tlsClientConfig`` that is not an object (a list, or JSON text) cannot be
checked key by key, so the whole value is left out.

The rule goes by the source block, not by the place of the block, so it
covers ``spec.source``, ``spec.sources``, the sources in ``status`` and
``operation``, and the template of an ApplicationSet alike. A string that
holds JSON, such as the ``liveState`` and ``targetState`` of a managed
resource, is read and masked the same way. Such a string that does not
parse is left out, and so is any text under a resource state key that does
not parse, whatever it starts with. The names, the chart, the repo
and the paths stay, so the trace still shows what the source is. The
shared filter then still runs on the result.
"""

from __future__ import annotations

import json
from typing import Any, Final

__all__ = ["LEFT_OUT", "TRACE_BODY_WITHHELD", "mask_answer"]

#: What the trace keeps in place of a masked value.
LEFT_OUT: Final[str] = "<left out by MEHO: can hold a secret>"

#: What the trace keeps in place of an answer the mask cannot read or walk.
TRACE_BODY_WITHHELD: Final[str] = "<response body left out: MEHO could not mask it>"


def _mask_entries(entries: Any, fields: tuple[str, ...]) -> None:
    """Replace *fields* of each object in the list *entries* by :data:`LEFT_OUT`."""
    if not isinstance(entries, list):
        return
    for entry in entries:
        if isinstance(entry, dict):
            for field in fields:
                if field in entry:
                    entry[field] = LEFT_OUT


def _mask_helm(helm: dict[str, Any]) -> None:
    for field in ("values", "valuesObject"):
        if field in helm:
            helm[field] = LEFT_OUT
    _mask_entries(helm.get("parameters"), ("value",))


def _mask_plugin(plugin: dict[str, Any]) -> None:
    _mask_entries(plugin.get("env"), ("value",))
    _mask_entries(plugin.get("parameters"), ("string", "array", "map"))


def _mask_kustomize(kustomize: dict[str, Any]) -> None:
    _mask_entries(kustomize.get("patches"), ("patch",))


def _mask_jsonnet(jsonnet: dict[str, Any]) -> None:
    _mask_entries(jsonnet.get("extVars"), ("value",))
    _mask_entries(jsonnet.get("tlas"), ("value",))


_SOURCE_BLOCKS: Final = {
    "helm": _mask_helm,
    "plugin": _mask_plugin,
    "kustomize": _mask_kustomize,
    "jsonnet": _mask_jsonnet,
}


#: Client private keys whose names the shared filter does not see as secret.
#: ``keyData`` is masked inside a ``tlsClientConfig`` object only, since the
#: name alone is too common to mask everywhere.
_TLS_CLIENT_CONFIG_KEY: Final = "tlsClientConfig"
_TLS_PRIVATE_KEY_FIELD: Final = "keyData"
_REPO_PRIVATE_KEY_FIELD: Final = "tlsClientCertKey"


#: The keys of a managed resource that hold its state as JSON text.
_RESOURCE_STATE_KEYS: Final = frozenset(
    {"liveState", "targetState", "normalizedLiveState", "predictedLiveState"}
)


def _mask_json_text(text: str, *, resource_state: bool = False) -> str:
    """*text* masked, when it is a JSON object or list; else *text* as it is.

    Text that starts like a JSON object or list but does not parse cannot be
    masked, so :data:`LEFT_OUT` takes its place. With *resource_state*, any
    text that does not parse becomes :data:`LEFT_OUT`, whatever it starts
    with; an empty text stays as it is.
    """
    if resource_state:
        if not text.strip():
            return text
    elif not text.lstrip().startswith(("{", "[")):
        return text
    try:
        parsed = json.loads(text)
    except ValueError:
        return LEFT_OUT
    if not isinstance(parsed, (dict, list)):
        return text
    before = json.dumps(parsed, sort_keys=True)
    masked = mask_answer(parsed)
    if json.dumps(masked, sort_keys=True) == before:
        return text
    return json.dumps(masked, ensure_ascii=False)


def mask_answer(body: Any) -> Any:
    """*body* with source values and client private keys replaced by :data:`LEFT_OUT`.

    Walks objects and lists at any depth and changes them in place (a freshly
    parsed answer). A string that holds a JSON object or list is masked too
    and comes back as new JSON text; a string that starts like one but does
    not parse becomes :data:`LEFT_OUT`, as does any text under a resource
    state key that does not parse; any other string comes back as it is.
    """
    if isinstance(body, dict):
        for key, value in body.items():
            if key in _RESOURCE_STATE_KEYS and isinstance(value, str):
                body[key] = _mask_json_text(value, resource_state=True)
            else:
                body[key] = mask_answer(value)
        if _REPO_PRIVATE_KEY_FIELD in body:
            body[_REPO_PRIVATE_KEY_FIELD] = LEFT_OUT
        tls = body.get(_TLS_CLIENT_CONFIG_KEY)
        if isinstance(tls, dict):
            if _TLS_PRIVATE_KEY_FIELD in tls:
                tls[_TLS_PRIVATE_KEY_FIELD] = LEFT_OUT
        elif tls is not None:
            body[_TLS_CLIENT_CONFIG_KEY] = LEFT_OUT
        for key, mask in _SOURCE_BLOCKS.items():
            block = body.get(key)
            if isinstance(block, dict):
                mask(block)
    elif isinstance(body, list):
        for index, item in enumerate(body):
            body[index] = mask_answer(item)
    elif isinstance(body, str):
        return _mask_json_text(body)
    return body
