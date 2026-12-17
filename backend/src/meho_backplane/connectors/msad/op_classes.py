# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The op classes the Active Directory connector declares for its own operations.

See :mod:`meho_backplane.op_classes`. The broadcast classifier reads these
before its pattern rules.
"""

from meho_backplane.op_classes import (
    declare_card_reads_no_secret_ref,
    declare_op_classes,
    declare_per_call_approval,
)

declare_op_classes(
    # The AD password set. The password comes from Vault at run time, and
    # params carry only the ``password_ref`` reference. The class keeps even
    # that off the feed, stores the approval input encrypted, and the flight
    # recorder keeps no body for it.
    credential_write=("msad.user.set-password",),
)

# A group membership gives rights in the domain, so a person approves each
# membership change. No standing grant and no run approval covers it.
declare_per_call_approval(("msad.group.add-member", "msad.group.remove-member"))

# A call that sets the ref input waits for a person (x-meho-secret-ref). The
# card hooks of these ops show the ref or read the target, never the named
# secret, so the card keeps them (meho_backplane.operations.secret_ref).
declare_card_reads_no_secret_ref(("msad.user.set-password",))
