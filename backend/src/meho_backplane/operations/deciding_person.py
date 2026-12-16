# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The person who decides a waiting request, as plain values.

:func:`~meho_backplane.operations.approval_queue.may_decide` takes this
instead of a signed-in login. Two places make it:

* the approve and the reject turn the login of the person who clicks into
  these values at the door
  (:func:`~meho_backplane.operations.approval_queue.deciding_person`);
* the list of who may approve asks the same function once per role, with
  a second person who clicks in the web console
  (:func:`~meho_backplane.operations.approval_queue.second_person`).

So the list names exactly the roles whose click goes through.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING

from meho_backplane.auth.operator import MACHINE_PRINCIPAL_KINDS

if TYPE_CHECKING:
    from meho_backplane.policy.approvals_part import Role
    from meho_backplane.policy.approve_rule import Relation

__all__ = ["DecidingPerson"]

#: The login kinds of a machine: an agent, a service and a runner.
_MACHINE_KINDS = frozenset(kind.value for kind in MACHINE_PRINCIPAL_KINDS)


@dataclass(frozen=True, kw_only=True)
class DecidingPerson:
    """What every check of who may decide a request reads about the person.

    * ``role``: the role for the approve rule, in the tenant of the request.
    * ``relation``: the person's relation to the request (their own, their
      own agent's, another person's, an agent's).
    * ``platform_admin``: the Platform Admin mark.
    * ``web_console``: the person clicks in the web console.
    * ``change_is_for_them``: the request sets the password of this
      person's own login.
    * ``principal_kind``: ``user`` for a person; ``agent``, ``service`` or
      ``runner`` for a machine login, which never decides.
    * ``approver``: a Reader with the ``approver`` flag.
    * ``tenant_chosen``: the person works in a chosen tenant.
    * ``sub`` and ``role_label`` (the role group of the login): only for
      the words of a refusal and the log. No check reads them.
    """

    role: Role
    relation: Relation
    platform_admin: bool
    web_console: bool
    change_is_for_them: bool
    principal_kind: str
    approver: bool
    tenant_chosen: bool
    sub: str
    role_label: str

    @property
    def human(self) -> bool:
        """True for a person; a machine login never decides."""
        return self.principal_kind not in _MACHINE_KINDS
