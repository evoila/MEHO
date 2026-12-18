# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The check the parser fuzz tests share.

A parser either answers or raises one of the errors its callers turn into a
clean refusal. Any other error reaches the caller as a crash (a 500 on an API
route).
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any


def assert_fails_closed(
    parse: Callable[[Any], object],
    data: Any,
    allowed: tuple[type[BaseException], ...],
) -> None:
    """Call ``parse(data)``; fail when it raises an error not in *allowed*."""
    try:
        parse(data)
    except allowed:
        return
    except Exception as exc:
        names = ", ".join(error.__name__ for error in allowed)
        raise AssertionError(
            f"{parse.__qualname__} raised {type(exc).__name__}: {exc!s:.200}. "
            f"Only these errors are a clean refusal: {names}"
        ) from exc
