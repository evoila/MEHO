# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The op classes the RKE2 connector declares for its own operations.

See :mod:`meho_backplane.op_classes`. The broadcast classifier reads these
before its pattern rules.
"""

from meho_backplane.op_classes import declare_op_classes, declare_root_shell

declare_op_classes(
    # The config read replaces the join tokens, the etcd S3 credentials and
    # the login part of the datastore address. The free lists of the file
    # (``*-arg``, ``*-extra-env``, ``*-extra-mount``) and its other addresses
    # are returned as they are and can hold a secret that a person typed in.
    # No field name tells that, so the answer counts as one that can hold a
    # secret value. With the shipped policy a call waits for a person, unless
    # a standing grant or a run approval that a person gave for this
    # operation covers it.
    credential_read=("rke2.node.config.get",),
    # G-Node/RKE2-T2 #2429 -- the server-token rotate mints a new join token
    # server-side. The handler never returns the token value (only a Vault
    # pointer), but ``.rotate`` would otherwise classify ``other`` and
    # broadcast full params and detail. The class collapses the broadcast
    # to aggregate-only as defence-in-depth.
    credential_mint=("rke2.token.rotate",),
    # G-Node/RKE2-T3 #2430 -- the node-config write. Its ``patch`` param
    # carries key -> value edits, and an RKE2 ``config.yaml`` body holds
    # ``token:`` / ``agent-token:`` join credentials, so a plain ``write``
    # class (the ``.update`` suffix) would broadcast a written token in
    # full. The op result itself returns key NAMES only.
    credential_write=("rke2.node.config.update",),
    # The snapshot save makes the node write a new file with all cluster
    # data. Its name has no write word, so the class is declared here.
    write=("rke2.etcd-snapshot.save",),
)

# The writes run their command as root on the node: the token rotate through
# the sudo helper, the others over an SSH login as root. A run approval never
# covers these: a person approves each call.
declare_root_shell(
    (
        "rke2.token.rotate",
        "rke2.node.service.restart",
        "rke2.node.config.update",
        "rke2.etcd-snapshot.save",
    )
)
