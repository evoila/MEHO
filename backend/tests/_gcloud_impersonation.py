# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Let every tenant act as every service account, for gcloud tests about other things.

A gcloud target may only act as a service account that
``GCLOUD_IMPERSONATION_BY_TENANT`` lists for its tenant. Most gcloud tests
check other behaviour (paging, approvals, rows) with made-up targets of
random tenants. They call :func:`allow_every_service_account` so the real
check still runs but lets each account through. The tenant check itself is
tested with the real setting in ``test_connectors_gcloud_tenant_binding.py``.
"""

from __future__ import annotations

import pytest

from meho_backplane.connectors.gcloud import session


class _EverySA(frozenset[str]):
    """A set that holds every service account."""

    def __contains__(self, _item: object) -> bool:
        return True


class _AllowEverySA:
    """Stands in for the settings: every tenant may use every service account."""

    def gcloud_impersonation_sas(self, _tenant_id: object) -> frozenset[str]:
        return _EverySA()


def allow_every_service_account(monkeypatch: pytest.MonkeyPatch) -> None:
    """Let every tenant's gcloud target act as any service account in this test."""
    monkeypatch.setattr(session, "get_settings", _AllowEverySA)
