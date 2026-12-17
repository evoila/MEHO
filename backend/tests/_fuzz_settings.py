# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The one Hypothesis setting the property fuzz tests share.

The fuzz tests (``tests/test_fuzz_*.py``) throw generated input at MEHO's
security checks: PowerShell quoting, path parameters, the target address
guard and redaction. ``derandomize=True`` makes Hypothesis pick its examples
from a fixed seed, so every CI run tries the same inputs and a failure on CI
fails the same way on a laptop. ``database=None`` keeps it from saving or
replaying examples between runs, which would make two runs differ. There is
no time limit per example: a slow CI runner must not turn into a flaky test.
"""

from __future__ import annotations

from hypothesis import settings

FUZZ = settings(derandomize=True, database=None, deadline=None, max_examples=300)
