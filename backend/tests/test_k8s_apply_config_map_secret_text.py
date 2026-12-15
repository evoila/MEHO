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

Four everyday shapes name a Secret under a secret-named key, and the text
step hides that key: MEHO keeps their params in the store. Four other
shapes name a Secret under a key that is no secret name: their params stay
on the row. A dry run that the server refuses with an answer that echoes
the manifest leaves no part of a value on the card or in the log. The
park check and the card read the manifest in a worker thread, so other
work goes on meanwhile.
"""

from __future__ import annotations

import asyncio
import json
import threading
import uuid
from typing import Any

import pytest
from structlog.testing import capture_logs

from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import ApprovalRequest
from meho_backplane.operations import _preview, approval_queue, dispatch
from tests.test_k8s_apply_card_through_dispatch import (
    _CONNECTOR_ID,
    _bff_env,
    _console_card,
    _kubernetes_registry,
    _login,
    _park,
    _setup,
    _StandInServer,
    _Target,
    _views,
)
from tests.test_k8s_apply_object_summary import _Response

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


_POD = "apiVersion: v1\nkind: Pod\nmetadata: {name: app, namespace: prod}\nspec:\n"


@pytest.mark.parametrize(
    ("manifest", "kept_in_the_store"),
    [
        pytest.param(
            "apiVersion: v1\nkind: ServiceAccount\nmetadata: {name: builder, namespace: ci}\n"
            "secrets:\n- name: builder-token\n",
            True,
            id="service-account-secrets",
        ),
        pytest.param(
            _POD + "  imagePullSecrets:\n  - name: regcred\n"
            "  containers:\n  - {name: app, image: app:1}\n",
            True,
            id="image-pull-secrets",
        ),
        pytest.param(
            _POD + "  containers:\n  - {name: app, image: app:1}\n"
            "  volumes:\n  - name: certs\n    secret:\n      secretName: app-tls\n",
            True,
            id="secret-volume",
        ),
        pytest.param(
            "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: app-values, namespace: prod}\n"
            "data:\n  values.yaml: |\n    auth:\n      existingSecret: db-auth\n",
            True,
            id="helm-existing-secret",
        ),
        pytest.param(
            _POD + "  containers:\n  - name: app\n    image: app:1\n"
            "    envFrom:\n    - secretRef: {name: app-env}\n",
            False,
            id="env-from-secret-ref",
        ),
        pytest.param(
            _POD + "  containers:\n  - name: app\n    image: app:1\n    env:\n"
            "    - name: DB_HOST\n      valueFrom:\n"
            "        secretKeyRef: {name: db, key: host}\n",
            False,
            id="value-from-secret-key-ref",
        ),
        pytest.param(
            "apiVersion: networking.k8s.io/v1\nkind: Ingress\n"
            "metadata: {name: app, namespace: prod}\n"
            "spec:\n  tls:\n  - hosts: [app.example.test]\n    secretName: app-tls\n",
            False,
            id="ingress-tls",
        ),
        pytest.param(
            "apiVersion: cert-manager.io/v1\nkind: Certificate\n"
            "metadata: {name: app, namespace: prod}\n"
            "spec:\n  secretName: app-tls\n  dnsNames: [app.example.test]\n",
            False,
            id="certificate",
        ),
    ],
)
def test_a_manifest_that_names_a_secret_under_a_secret_name_is_kept_in_the_store(
    monkeypatch: pytest.MonkeyPatch, manifest: str, kept_in_the_store: bool
) -> None:
    _setup(monkeypatch, _StandInServer())

    row = _park(_login("person-token"), manifest)

    if kept_in_the_store:
        assert (row.params, row.execution_handle is not None) == (None, True)
    else:
        assert (row.params, row.execution_handle) == ({"manifest": manifest}, None)


_ECHOED_VALUE = "x1madeupZ9"
_XML_MANIFEST = (
    "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: app-config, namespace: prod}\n"
    "data:\n  app.xml: |\n    <db><password>" + _ECHOED_VALUE + "</password></db>\n"
)


class _EchoingServer(_StandInServer):
    """Refuses the dry run with 422, and the answer echoes the file text."""

    async def server_side_apply(self, resource: Any, **kwargs: Any) -> _Response:
        self.requests.append(("apply", resource.kind, kwargs["name"]))
        assert kwargs["dry_run"] == "All"
        text = kwargs["body"]["data"]["app.xml"]
        message = f'ConfigMap "app-config" is invalid: data[app.xml]: Invalid value: "{text}"'
        return _Response(422, {"kind": "Status", "message": message})


def test_a_refused_dry_run_that_echoes_a_password_shows_no_part_of_it(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _setup(monkeypatch, _EchoingServer())

    with capture_logs() as logs:
        row = _park(_login("person-token"), _XML_MANIFEST)

    assert row.params is None
    assert row.proposed_effect is not None
    assert row.proposed_effect["preview_unavailable"] is True
    assert "422" in row.proposed_effect["preview_error"]
    shown = [json.dumps(row.proposed_effect), _console_card(row)]
    shown += [json.dumps(view) for view in _views(row).values()]
    failed = [entry for entry in logs if entry.get("event") == "proposed_effect_preview_failed"]
    assert failed
    shown += [json.dumps(logs, default=str)]
    for text in shown:
        assert _ECHOED_VALUE not in text
        assert "x1madeup" not in text


@pytest.mark.parametrize("refused", [False, True], ids=["dry-run-works", "dry-run-refused"])
def test_other_work_goes_on_while_the_card_reads_the_manifest(
    monkeypatch: pytest.MonkeyPatch, refused: bool
) -> None:
    """The park check and the card of ``k8s.apply`` read the manifest in a worker thread.

    Each read of the manifest text, or of the error of a refused dry run,
    waits for the event loop to answer. On the loop thread itself no answer
    can come, and the wait ends with ``False``.
    """
    _setup(monkeypatch, _EchoingServer() if refused else _StandInServer())
    manifest, value = (_XML_MANIFEST, _ECHOED_VALUE) if refused else (_MANIFEST, _YAML_VALUE)
    waiting: list[threading.Event] = []
    answered: list[bool] = []

    def _waits_for_other_work(real: Any) -> Any:
        def read(node: Any, **kwargs: Any) -> Any:
            if value in json.dumps(node, default=str):
                event = threading.Event()
                waiting.append(event)
                answered.append(event.wait(5))
            return real(node, **kwargs)

        return read

    for module, name in (
        (approval_queue, "hide_secret_text_leaves"),
        (_preview, "hide_secret_text_leaves"),
        (_preview, "hide_secret_text"),
    ):
        monkeypatch.setattr(module, name, _waits_for_other_work(getattr(module, name)))

    async def _park_beside_other_work() -> ApprovalRequest:
        async def _other_work() -> None:
            while True:
                for event in waiting:
                    event.set()
                await asyncio.sleep(0.01)

        other = asyncio.create_task(_other_work())
        try:
            result = await dispatch(
                operator=_login("person-token"),
                connector_id=_CONNECTOR_ID,
                op_id="k8s.apply",
                target=_Target(),
                params={"manifest": manifest},
            )
        finally:
            other.cancel()
        assert result.status == "awaiting_approval", result
        async with get_sessionmaker()() as session:
            row = await session.get(
                ApprovalRequest, uuid.UUID(result.extras["approval_request_id"])
            )
        assert row is not None
        return row

    row = asyncio.run(_park_beside_other_work())

    assert row.params is None
    assert len(answered) >= (3 if refused else 2)
    assert all(answered), answered


#: A private key with no END line, as in ``test_secret_text_in_params.py``.
# Joined at run time, as in ``test_capture_secret_scan.py``: the secret scan
# of the repository reads no key marker in this file.
_KEY_LINE = "private_key: -----BEGIN " + "PRIVATE KEY-----"
_KEY_BODY = "x1madeup" * 8


def test_the_card_hides_a_key_body_in_a_config_map_file(monkeypatch: pytest.MonkeyPatch) -> None:
    _setup(monkeypatch, _StandInServer())
    manifest = (
        "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: keys, namespace: prod}\n"
        f"data:\n  key.txt: |\n    {_KEY_LINE}\n    {_KEY_BODY}\n"
    )

    row = _park(_login("person-token"), manifest)

    assert row.proposed_effect is not None
    # main's card: "private_key: [REDACTED:pem_private_key]"
    data = row.proposed_effect["preview"]["manifest"][0]["data"]
    assert data == {"key.txt": 'private_key: "[REDACTED:param_name]"'}
    shown = [json.dumps(row.proposed_effect), _console_card(row)]
    shown += [json.dumps(view) for view in _views(row).values()]
    for text in shown:
        assert _KEY_BODY not in text


def test_the_card_of_a_key_in_two_container_args_is_the_card_of_main(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The text step adds nothing here: the card is the one main builds."""
    _setup(monkeypatch, _StandInServer())
    manifest = (
        "apiVersion: v1\nkind: Pod\nmetadata: {name: app, namespace: prod}\nspec:\n"
        "  containers:\n  - name: app\n    image: app:1\n    args:\n"
        f"    - '{_KEY_LINE}'\n    - {_KEY_BODY}\n"
    )

    row = _park(_login("person-token"), manifest)

    assert row.proposed_effect is not None
    preview = row.proposed_effect["preview"]
    assert preview["manifest"] == [
        {
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": {"name": "app", "namespace": "prod"},
            "spec": {
                "containers": [
                    {"args": {"bytes": 104, "hidden": True}, "image": "app:1", "name": "app"}
                ]
            },
        }
    ]
    assert preview["run_commands"] == [
        {
            "args": ["[REDACTED:api_key]", _KEY_BODY],
            "container": "app",
            "image": "app:1",
            "object": "Pod/prod/app",
        }
    ]
