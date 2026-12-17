# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The op classes the Keycloak connector declares for its own operations.

See :mod:`meho_backplane.op_classes`. The broadcast classifier reads these
before its pattern rules.
"""

from meho_backplane.op_classes import (
    declare_card_reads_no_secret_ref,
    declare_op_classes,
    declare_per_call_approval,
)

declare_op_classes(
    # Takes the realm's SMTP password as a reference
    # (``smtp_password_secret_ref``) and sends the read value to Keycloak.
    # The pin keeps a waiting request's params in the encrypted handoff
    # store, keeps the request bodies out of flight-recorder traces and
    # sends only an aggregate to the feed.
    credential_write=("keycloak.realm.update",),
    # Makes a login flow and binds it to a client. Its params hold only a
    # client id, so it is a plain write. ``.ensure_approval_flow`` is not a
    # write suffix, so it needs this pin.
    # ``.ensure_passkey_code_skip`` copies and binds the realm's browser flow;
    # its params are empty, so it is a plain write too.
    # ``.ensure_approval_touch`` makes the console's touch flow and binds it;
    # its params hold only a client id.
    # ``.disable`` and ``.enable`` turn a user off and on. Their params hold
    # only a user id or username, so they are plain writes.
    write=(
        "keycloak.user.disable",
        "keycloak.user.enable",
        "keycloak.authflow.ensure_approval_flow",
        "keycloak.authflow.ensure_passkey_code_skip",
        "keycloak.authflow.ensure_approval_touch",
    ),
)

# Takes client roles away from a login. No standing grant and no run
# approval covers it: a person approves each call. The writes that are
# changes of rights get this mark when they are registered
# (:mod:`.rights_changes`), so they are not listed here.
declare_per_call_approval(("keycloak.role_mapping.client.remove",))

# A call that sets the ref input waits for a person (x-meho-secret-ref). The
# card hooks of these ops show the ref or read the target, never the named
# secret, so the card keeps them (meho_backplane.operations.secret_ref).
declare_card_reads_no_secret_ref(
    (
        "keycloak.realm.update",
        "keycloak.user.check_login",
        "keycloak.user.create",
        "keycloak.user.reset_password",
    )
)
