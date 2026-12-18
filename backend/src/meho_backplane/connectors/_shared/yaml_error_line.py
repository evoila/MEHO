# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Say where a YAML text failed to parse, without quoting any of it.

``str(exc)`` of a PyYAML error quotes the bad line of the text. A kubeconfig,
an RKE2 config file or a login answer can hold a token or a private key on
that line, so an error message uses :func:`yaml_error_line` instead: the line
number only.
"""

from __future__ import annotations

__all__ = ["yaml_error_line"]


def yaml_error_line(exc: BaseException) -> str:
    """Return `` (line N)`` for a YAML parse error, or an empty string."""
    mark = getattr(exc, "problem_mark", None) or getattr(exc, "context_mark", None)
    line = getattr(mark, "line", None)
    return f" (line {line + 1})" if isinstance(line, int) else ""
