# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The op classes the pfSense connector declares for its own operations.

See :mod:`meho_backplane.op_classes`. The broadcast classifier reads these
before its pattern rules.
"""

from meho_backplane.op_classes import (
    declare_op_classes,
    declare_per_call_approval,
    declare_root_shell,
)

declare_op_classes(
    # The two reads return config text. Known secret fields and shapes are
    # replaced, but a free-text field (a description, a note, a cron or shell
    # command, custom config text, a URL) is returned as it is and can hold a
    # secret that a person typed in. No field name tells that, so the answer
    # counts as one that can hold a secret value. With the shipped policy a
    # call waits for a person, unless a standing grant or a run approval that
    # a person gave for this operation covers it.
    credential_read=("pfsense.config.show", "pfsense.config.history"),
    # VPN onboarding (#3993). ``.sync`` is not a write suffix. ``user.create``
    # makes a password on the firewall and sends it to Vault: the answer holds
    # none, but the op mints a secret.
    credential_mint=("pfsense.openvpn.user.create",),
    # User flag writes (#3937): ``.disable`` / ``.enable`` are not write
    # suffixes, and a suffix would also relabel the flat ``meho_`` mirror.
    # The params carry only a user name, so plain ``write``.
    write=(
        "pfsense.openvpn.csc.sync",
        "pfsense.openvpn.rule.sync",
        "pfsense.user.disable",
        "pfsense.user.enable",
    ),
)

# The SSH login on pfSense is ``admin``, which is root (uid 0). Every config
# write runs a ``pfSsh.php playback`` script as that user, so it runs a
# command as root on the host. A run approval never covers these: a person
# approves each call. ``pfsense.diag.ping`` also runs over SSH, but it is a
# read with a fixed command and is not marked.
declare_root_shell(
    (
        "pfsense.gateway.add",
        "pfsense.route.static.add",
        "pfsense.filter.rule.add",
        "pfsense.filter.rule.delete",
        "pfsense.user.enable",
        "pfsense.user.disable",
        "pfsense.gateway.delete",
        "pfsense.route.static.delete",
        "pfsense.alias.delete",
        "pfsense.alias.member.remove",
        "pfsense.nat.delete",
        "pfsense.openvpn.csc.sync",
        "pfsense.openvpn.rule.sync",
        "pfsense.openvpn.user.create",
        "pfsense.openvpn.user.delete",
    )
)

# Creating or deleting a VPN user gives or takes a login. A person approves
# each call; a standing grant never covers them.
declare_per_call_approval(("pfsense.openvpn.user.create", "pfsense.openvpn.user.delete"))
