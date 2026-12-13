# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The console's second sign-in client (#6282).

The console has its own approval client
(:attr:`~meho_backplane.settings.Settings.ui_keycloak_approve_client_id`,
default ``meho-web-approve``). Keycloak binds it to the approval sign-in
flow ``meho approval sign-in level``, the flow of the command line's
approval client. The console's normal login does not use this client.

The console signs a person in once more with this client and keeps the
token of that sign-in on the session row
(:mod:`meho_backplane.ui.auth.approval_sign_in_routes`). It is the proof of
a fresh sign-in before the console shows a secret value
(:mod:`meho_backplane.ui.routes.secret_values.sign_in`).

An approve in the console does not use it: the session's own sign-in is
enough (:func:`~meho_backplane.auth.approval_sign_in.session_auth`).
"""

from __future__ import annotations

from meho_backplane.auth.operator import Operator, is_human_principal
from meho_backplane.settings import Settings

__all__ = ["is_web_approval_sign_in"]


def is_web_approval_sign_in(operator: Operator, settings: Settings) -> bool:
    """Whether the token comes from a person's console approval sign-in.

    True only for a person whose token's ``azp`` claim is the console's
    approval client. An empty client setting means no token is one.
    """
    client_id = settings.ui_keycloak_approve_client_id
    return bool(client_id) and is_human_principal(operator) and operator.azp == client_id
