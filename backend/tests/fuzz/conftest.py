# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Hypothesis settings for the fuzz tests.

Two profiles, picked by ``MEHO_FUZZ_PROFILE``:

- ``ci`` (the default): few inputs, the same inputs on every run, no stored
  examples. The pull request run uses it, so it stays fast and never flaky.
- ``nightly``: many random inputs. A failing input is kept in the example
  folder ``MEHO_FUZZ_DB`` (default ``.hypothesis/examples``), so the next run
  tries it first. The nightly workflow keeps that folder only encrypted.
"""

from __future__ import annotations

import os

from hypothesis import HealthCheck, settings
from hypothesis.database import DirectoryBasedExampleDatabase

settings.register_profile(
    "ci",
    max_examples=40,
    derandomize=True,
    database=None,
    deadline=None,
    suppress_health_check=[HealthCheck.too_slow],
)
settings.register_profile(
    "nightly",
    max_examples=3000,
    deadline=None,
    database=DirectoryBasedExampleDatabase(os.environ.get("MEHO_FUZZ_DB", ".hypothesis/examples")),
    suppress_health_check=[HealthCheck.too_slow],
)
settings.load_profile(os.environ.get("MEHO_FUZZ_PROFILE", "ci"))
