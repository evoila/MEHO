# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Let older ingest tests read their files from the shared ingest root.

Bulk ingest reads only from ``<KB_INGEST_ROOT>/<tenant_id>``. Most ingest
tests write their files straight into ``KB_INGEST_ROOT`` and make up a
tenant per test, so they call :func:`use_shared_ingest_root` to keep the
root check without the tenant folder. ``test_kb_ingest_tenant_root.py``
checks the tenant folder itself.
"""

from __future__ import annotations

import uuid
from pathlib import Path

import pytest

from meho_backplane.kb import directory_ingest
from meho_backplane.settings import get_settings


def use_shared_ingest_root(monkeypatch: pytest.MonkeyPatch) -> None:
    """Make the ingest root check use ``KB_INGEST_ROOT`` itself for every tenant."""

    def _shared_root(_tenant_id: uuid.UUID) -> Path:
        return Path(get_settings().kb_ingest_root)

    monkeypatch.setattr(directory_ingest, "tenant_ingest_root", _shared_root)
