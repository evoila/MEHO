# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""``vendor_path``: a call's values go into a vendor path as one encoded segment each."""

from __future__ import annotations

from typing import Any

import pytest
from meho_connector_kit import VendorPathError as KitVendorPathError
from meho_connector_kit import vendor_path as kit_vendor_path

from meho_backplane.connectors._shared.vendor_path import VendorPathError, vendor_path
from meho_backplane.own_message import ConnectorOwnMessage


def test_values_are_encoded_as_one_segment_each() -> None:
    path = vendor_path(
        "/api/v1/projects/{project}/repos/{repo}/tags/{tag}",
        project="team a",
        repo="nginx?x=1#y",
        tag=42,
    )
    assert path == "/api/v1/projects/team%20a/repos/nginx%3Fx%3D1%23y/tags/42"


def test_plain_names_with_a_dot_and_non_ascii_stay_readable() -> None:
    assert vendor_path("/v/{name}", name="release-1.2.3_x~") == "/v/release-1.2.3_x~"
    assert vendor_path("/v/{name}", name="café") == "/v/caf%C3%A9"


@pytest.mark.parametrize(
    "value",
    [
        "../admin",
        "..",
        ".",
        "a/../b",
        "a/b",
        "..\\admin",
        "team%2F..",
        "team%2f..",
        "%2e%2e",
        "%2E%2E%2Fadmin",
        "a%5Cb",
        "a%5cb",
        "name\x00",
        "line\nbreak",
        "tab\tname",
        "",
    ],
)
def test_a_path_step_or_an_odd_value_is_refused(value: str) -> None:
    with pytest.raises(VendorPathError):
        vendor_path("/api/items/{name}", name=value)


@pytest.mark.parametrize("value", [None, True, False, 1.5, b"x", ["a"], {"a": 1}])
def test_a_value_of_another_type_is_refused(value: Any) -> None:
    with pytest.raises(VendorPathError, match="text or a whole number"):
        vendor_path("/api/items/{name}", name=value)


def test_a_missing_or_an_extra_value_is_refused() -> None:
    with pytest.raises(VendorPathError, match=r"\['repo'\]"):
        vendor_path("/p/{project}/r/{repo}", project="a")
    with pytest.raises(VendorPathError, match=r"\['typo'\]"):
        vendor_path("/p/{project}", project="a", typo="b")


def test_the_message_names_the_field_never_the_value() -> None:
    secret_looking = "../Made-Up-Value-77"
    with pytest.raises(VendorPathError) as caught:
        vendor_path("/api/items/{name}", name=secret_looking)
    assert "name" in str(caught.value)
    assert "Made-Up-Value-77" not in str(caught.value)


def test_the_error_is_an_own_message_and_a_value_error() -> None:
    assert issubclass(VendorPathError, ConnectorOwnMessage)
    assert issubclass(VendorPathError, ValueError)


def test_the_kit_hands_out_the_same_helper() -> None:
    assert kit_vendor_path is vendor_path
    assert KitVendorPathError is VendorPathError
