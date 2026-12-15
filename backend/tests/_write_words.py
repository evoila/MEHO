# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Words in a typed op id that say "this operation changes something".

Only tests read this list. The contract check
(``tests/cross/test_operation_contracts.py``) uses it to refuse a ``safe``
operation whose id says it writes, and the tests of a connector use it to
check that a read has no write word in its id.

The list is not in ``backend/src/``: no code of MEHO reads a name to
decide what an operation does (``tests/test_decisions_read_no_names.py``).
Every delete sign of ``meho_backplane.delete_names`` is also a write word;
``tests/test_delete_names.py`` proves that.
"""

from __future__ import annotations

import re
from typing import Final

__all__ = ["WRITE_WORDS", "write_word_in_op_id"]

#: Whole words in a typed op id that say the operation changes something.
#: Matched case-insensitively on the parts between ``.``, ``_`` and ``-``,
#: so "set" inside "settings" and "run" inside "runtime" do not count.
WRITE_WORDS: Final[frozenset[str]] = frozenset(
    {
        "add",
        "apply",
        "assign",
        "cordon",
        "create",
        "delete",
        "deploy",
        "destroy",
        "disable",
        "drain",
        "elevate",
        "enable",
        "evict",
        "exec",
        "grant",
        "import",
        "install",
        "move",
        "patch",
        "power",
        "purge",
        "put",
        "reboot",
        "register",
        "remove",
        "renew",
        "reset",
        "restart",
        "restore",
        "resume",
        "revert",
        "revoke",
        "rotate",
        "run",
        "save",
        "scale",
        "set",
        "shutdown",
        "start",
        "stop",
        "suspend",
        "sync",
        "unassign",
        "uninstall",
        "unregister",
        "update",
        "upload",
        "write",
    }
)

_OP_ID_WORD_SPLIT_RE: Final[re.Pattern[str]] = re.compile(r"[._-]")


def write_word_in_op_id(op_id: str) -> str | None:
    """Return the first whole word in a typed op id that means "write", or ``None``.

    ``rke2.etcd-snapshot.save`` returns ``"save"``; ``vm.settings.get`` and
    ``node.runtime.show`` return ``None`` because "set" and "run" are only
    parts of a longer word.
    """
    for word in _OP_ID_WORD_SPLIT_RE.split(op_id):
        if word.lower() in WRITE_WORDS:
            return word
    return None
