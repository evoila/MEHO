# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The approve answer of a secret reveal names only the value page of the web console.

MEHO returns a secret value only on a value page of the web console, and the
command line has no command that writes one. So the next step after the
approve of a request with ``reveal_secret``, and the refusal of
``run_approved_request`` on such a request, name the value page of that
request and no other way.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterator
from types import SimpleNamespace
from typing import Any, cast

import pytest

from meho_backplane.operations.approved_reveal import (
    SHOW_VALUE_STEP,
    _is_a_reveal_text,
    result_waiting_for_requester,
)
from meho_backplane.settings import get_settings


@pytest.fixture(autouse=True)
def _settings_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", "https://keycloak.test/realms/meho")
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", "meho-backplane")
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


def _reveal_request(op_id: str) -> Any:
    return cast(Any, SimpleNamespace(id=uuid.uuid4(), op_id=op_id, reveal_secret=True))


@pytest.mark.parametrize("op_id", ["vault.kv.read", "secret.handoff.export"])
def test_texts_of_an_approved_reveal_name_only_the_value_page(op_id: str) -> None:
    request = _reveal_request(op_id)

    step = result_waiting_for_requester(request).extras["next_step"]
    refusal = _is_a_reveal_text(request)

    for text in (step, refusal):
        assert f"(`/ui/secret-values/{request.id}`)" in text
        assert "meho " not in text
        assert "/api/v1/" not in text
        assert "POST" not in text
        assert "approval_request_id" not in text
        assert "call_operation" not in text
        assert "button" not in text
    assert step.startswith("Approved. The operation did not run. It runs once, ")
    assert SHOW_VALUE_STEP in step
    assert "`run_approved_request`. Nothing ran, and this call used up nothing." in refusal
