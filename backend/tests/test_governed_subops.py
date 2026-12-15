# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Unit tests for the governed-subop discovery registry + classifier (#3349).

Covers the connector-agnostic core
(:mod:`meho_backplane.operations.governed_subops`) and the vmware-rest
wiring that populates it from the ``_SUB_OPS_*`` / ``_VIM_SUB_OPS_*``
manifests — asserting the child sets are derived (not re-typed) and that a
delete / rollback leg is flagged un-grantable.
"""

from __future__ import annotations

from collections.abc import Iterator

import pytest

from meho_backplane.operations.governed_subops import (
    classify_subop_grantability,
    governed_subops_for,
    register_governed_subops,
    registered_governed_subop_surfaces,
)
from meho_backplane.settings import get_settings
from tests._step_lists import own_step_lists


@pytest.fixture(autouse=True)
def _settings_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", "https://keycloak.test/realms/meho")
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", "meho-backplane")
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


@pytest.fixture(autouse=True)
def _clean_registry() -> Iterator[None]:
    with own_step_lists():
        yield


def test_register_dedups_and_lookup() -> None:
    """Registration de-dups children (a child can appear in both manifest halves)."""
    register_governed_subops(
        composite_op_id="x.composite.foo",
        connector_id="x-rest-1.0",
        sub_op_ids=("POST:/a", "POST:/b", "POST:/a"),
    )
    [surface] = governed_subops_for("x.composite.foo")
    assert surface.connector_id == "x-rest-1.0"
    assert surface.sub_op_ids == ("POST:/a", "POST:/b")


def test_register_empty_is_noop() -> None:
    """A composite with no governed children registers nothing (no grant set)."""
    register_governed_subops(
        composite_op_id="x.composite.bare", connector_id="x-1.0", sub_op_ids=()
    )
    assert governed_subops_for("x.composite.bare") == ()


def test_own_step_lists_start_empty_and_put_the_old_lists_back() -> None:
    """A test that needs its own step lists leaves the lists of before as they were."""
    register_governed_subops(
        composite_op_id="x.composite.kept", connector_id="x-1.0", sub_op_ids=("POST:/a",)
    )
    kept = governed_subops_for("x.composite.kept")

    with own_step_lists():
        assert governed_subops_for("x.composite.kept") == ()
        register_governed_subops(
            composite_op_id="x.composite.own", connector_id="x-1.0", sub_op_ids=("POST:/b",)
        )

    assert registered_governed_subop_surfaces() == {"x.composite.kept": kept}


def _fail_inside_own_step_lists() -> None:
    """Raise inside ``own_step_lists``, as a test that fails does."""
    with own_step_lists():
        raise RuntimeError("the test failed")


def test_own_step_lists_put_the_old_lists_back_after_an_error() -> None:
    register_governed_subops(
        composite_op_id="x.composite.kept", connector_id="x-1.0", sub_op_ids=("POST:/a",)
    )
    kept = governed_subops_for("x.composite.kept")

    with pytest.raises(RuntimeError, match="the test failed"):
        _fail_inside_own_step_lists()

    assert registered_governed_subop_surfaces() == {"x.composite.kept": kept}


def test_classify_flags_delete_shaped() -> None:
    """The classifier flags delete-shaped ops un-grantable, others grantable."""
    assert classify_subop_grantability("POST:/vcenter/vm").grantable is True
    delete_leg = classify_subop_grantability("DELETE:/vcenter/vm/{vm}")
    assert delete_leg.grantable is False
    assert "delete-shaped" in (delete_leg.ungrantable_reason or "")


def test_classify_flags_vendor_delete_action_names() -> None:
    """A VI-JSON delete is a POST; its action name makes it un-grantable (#4632)."""
    destroy = classify_subop_grantability("POST:/VirtualMachine/{moId}/Destroy_Task")
    assert destroy.grantable is False
    assert "vendor action name 'Destroy_Task'" in (destroy.ungrantable_reason or "")
    assert classify_subop_grantability("POST:/VirtualMachine/{moId}/Reset_Task").grantable is True
