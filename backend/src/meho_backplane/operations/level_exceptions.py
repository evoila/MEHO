# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The built-in operations whose level may stay below the rule table.

The registration check leaves out a built-in operation whose level is below
the level the rule table gives (``_built_in_level_below_table`` in
:mod:`meho_backplane.operations.typed_register`). The lists here are the
only exceptions. Each entry is one operation of one connector: the key is
the connector id (``<impl_id>-<version>``) and the operation id. Another
connector, or another version of the same connector, that registers the
same operation id gets no exception from an entry.

* :data:`AS_ON_MAIN` gives an operation exactly one level and one approval
  mark. A pinned operation passes the check only at that level and mark,
  below, at or above the table; the other lists never allow it another one.
* :data:`NO_BLAST_RADIUS_PREVIEW_YET` lets an operation that is not pinned
  register at ``dangerous`` with ``requires_approval=True`` where the table
  gives ``destructive``.
* :data:`MOVES_WITH_SWITCH` named pinned operations without an approval
  mark whose higher level would make calls wait. It is empty since the
  switch to the new policy model: those operations now register at the
  table's level.

Each list only loses entries. ``backend/tests/snapshots/level_exceptions.json``
lists every member (:func:`render_members`), and the CI judge
(``scripts/ci/level_exceptions_judge.py``) fails on a member that the base
branch does not have. ``tests/test_level_fit_exceptions.py`` checks that the
file matches these lists, and that every entry is a registered built-in
operation below the table.

See ``docs/codebase/policy-classification.md``, "Registration checks the
level".
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from types import MappingProxyType
from typing import Final

__all__ = [
    "AS_ON_MAIN",
    "MOVES_WITH_SWITCH",
    "NO_BLAST_RADIUS_PREVIEW_YET",
    "ExceptionKey",
    "member_rows",
    "render_members",
]

#: One operation of one connector: ``(connector id, operation id)``.
type ExceptionKey = tuple[str, str]

_PINS: Final[dict[str, dict[str, tuple[str, bool]]]] = {
    "argocd-api-3.x": {
        "argocd.app.delete": ("dangerous", True),
        "argocd.app.rollback": ("dangerous", True),
        "argocd.app.set": ("dangerous", True),
        "argocd.app.sync": ("dangerous", True),
        "argocd.appproject.create": ("dangerous", True),
        "argocd.appproject.update": ("dangerous", True),
    },
    "azure-arm-2026.10": {
        "azure.network.dns.recordset.upsert": ("dangerous", True),
        "azure.role.assignment.delete": ("dangerous", True),
        "azure.storage.blob.link.create": ("dangerous", True),
    },
    "bind9-ssh-9.x": {
        "bind9.config.apply_file": ("dangerous", True),
        "bind9.config.apply_views": ("dangerous", True),
    },
    "freeipa-jsonrpc-4.x": {
        "freeipa.host.delete": ("dangerous", True),
        "freeipa.hostgroup.delete": ("dangerous", True),
        "freeipa.role.delete": ("dangerous", True),
        "freeipa.user.delete": ("dangerous", True),
    },
    "gcloud-rest-1.0": {
        "gcloud.iam.service_accounts.binding.remove": ("dangerous", True),
        "gcloud.iam.workload_identity_pools.delete": ("dangerous", True),
        "gcloud.iam.workload_identity_pools.providers.update_keys": ("dangerous", True),
    },
    "hyperv-ssh-2022.x": {
        "hyperv.checkpoints.delete": ("dangerous", True),
        "hyperv.checkpoints.revert": ("dangerous", True),
    },
    "k8s-1.x": {
        "k8s.apply": ("dangerous", True),
        "k8s.delete": ("dangerous", True),
        "k8s.exec": ("dangerous", True),
        "k8s.job.create": ("dangerous", True),
        "k8s.secret.update": ("dangerous", True),
    },
    "keycloak-admin-26.x": {
        "keycloak.client.update": ("dangerous", True),
        "keycloak.client_scope.protocol_mapper.update": ("dangerous", True),
        "keycloak.user.credential.delete": ("dangerous", True),
        "keycloak.user.required_actions.update": ("dangerous", True),
        "keycloak.user.reset_password": ("dangerous", True),
    },
    "linux-ssh-1.x": {
        "linux.file.write": ("dangerous", True),
        "linux.firewall.load": ("dangerous", True),
        "linux.script.run": ("dangerous", True),
        "linux.sysctl.write": ("dangerous", True),
    },
    "msad-ssh-2022.x": {
        "msad.computer.delete": ("dangerous", True),
        "msad.group.delete": ("dangerous", True),
        "msad.user.delete": ("dangerous", True),
    },
    "mssql-tds-2022.x": {
        "mssql.backup.restore": ("dangerous", True),
        "mssql.databases.drop": ("dangerous", True),
    },
    "pfsense-ssh-2.7": {
        "pfsense.openvpn.user.delete": ("dangerous", True),
        "pfsense.user.disable": ("dangerous", True),
    },
    "phpipam-rest-1.x": {
        "phpipam.address.release": ("dangerous", True),
    },
    "policy-registry-1.x": {
        "policy.apply": ("dangerous", True),
        "policy.classify": ("dangerous", True),
    },
    "proxmox-api-8.x": {
        "proxmox.api.write": ("dangerous", True),
    },
    "rke2-ssh-1.x": {
        "rke2.node.config.update": ("dangerous", True),
        "rke2.token.rotate": ("dangerous", True),
    },
    "secret-broker-1.x": {
        "secret.handoff.import": ("dangerous", True),
        "secret.move": ("dangerous", True),
    },
    "targets-registry-1.x": {
        "targets.remove": ("dangerous", True),
    },
    "vault-1.x": {
        "vault.auth.approle.delete": ("dangerous", True),
        "vault.auth.jwt.role.write": ("dangerous", True),
        "vault.auth.userpass.delete": ("dangerous", True),
        "vault.auth.userpass.disable": ("dangerous", True),
        "vault.auth.userpass.update_password": ("dangerous", True),
        "vault.auth.userpass.write": ("dangerous", True),
        "vault.identity.entity.write": ("dangerous", True),
        "vault.identity.entity_alias.write": ("dangerous", True),
        "vault.identity.group.delete": ("dangerous", True),
        "vault.identity.group.write": ("dangerous", True),
        "vault.identity.oidc.key.delete": ("dangerous", True),
        "vault.identity.oidc.role.delete": ("dangerous", True),
        "vault.kv.delete": ("dangerous", True),
        "vault.kv.folder.delete": ("dangerous", True),
        "vault.sys.policy.delete": ("dangerous", True),
        "vault.sys.policy.write": ("dangerous", True),
        "vault.token.create_and_store": ("dangerous", True),
        "vault.token.revoke_accessor": ("dangerous", True),
        "vault.token.role.write": ("dangerous", True),
    },
    "winsrv-ssh-2022.x": {
        "winsrv.feature.remove": ("dangerous", True),
        "winsrv.localuser.delete": ("dangerous", True),
        "winsrv.power.shutdown": ("dangerous", True),
    },
    "wsfc-ssh-2022.x": {
        "wsfc.nodes.evict": ("dangerous", True),
    },
}

_NO_PREVIEW: Final[dict[str, frozenset[str]]] = {
    "argocd-api-3.x": frozenset(
        {
            "argocd.app.delete",
            "argocd.app.rollback",
            "argocd.app.set",
            "argocd.app.sync",
            "argocd.appproject.create",
            "argocd.appproject.update",
        }
    ),
    "azure-arm-2026.10": frozenset(
        {
            "azure.migrate.import.start",
            "azure.network.dns.recordset.upsert",
            "azure.role.assignment.delete",
            "azure.storage.blob.link.create",
        }
    ),
    "bind9-ssh-9.x": frozenset(
        {
            "bind9.config.apply_file",
            "bind9.config.apply_views",
        }
    ),
    "freeipa-jsonrpc-4.x": frozenset(
        {
            "freeipa.host.delete",
            "freeipa.hostgroup.delete",
            "freeipa.pwpolicy.set",
            "freeipa.role.delete",
            "freeipa.user.delete",
            "freeipa.user.disable",
            "freeipa.user.password_expiry.set",
        }
    ),
    "gcloud-rest-1.0": frozenset(
        {
            "gcloud.iam.service_accounts.binding.remove",
            "gcloud.iam.workload_identity_pools.delete",
            "gcloud.iam.workload_identity_pools.providers.update_keys",
            "gcloud.storage.buckets.update_settings",
        }
    ),
    "gh-rest-3": frozenset(
        {
            "gh.composite.sub_issue_move",
        }
    ),
    "harbor-rest-2.x": frozenset(
        {
            "harbor.artifact.copy",
            "harbor.robot.create",
        }
    ),
    "hyperv-ssh-2022.x": frozenset(
        {
            "hyperv.checkpoints.delete",
            "hyperv.checkpoints.revert",
        }
    ),
    "k8s-1.x": frozenset(
        {
            "k8s.apply",
            "k8s.cronjob.run",
            "k8s.delete",
            "k8s.exec",
            "k8s.job.create",
            "k8s.secret.read_to_ref",
            "k8s.secret.update",
        }
    ),
    "keycloak-admin-26.x": frozenset(
        {
            "keycloak.authflow.ensure_approval_touch",
            "keycloak.client.update",
            "keycloak.client_scope.protocol_mapper.update",
            "keycloak.realm.update",
            "keycloak.user.credential.delete",
            "keycloak.user.required_actions.update",
            "keycloak.user.reset_password",
        }
    ),
    "linux-ssh-1.x": frozenset(
        {
            "linux.file.write",
            "linux.firewall.confirm",
            "linux.firewall.load",
            "linux.script.run",
            "linux.service.control",
            "linux.sysctl.write",
        }
    ),
    "msad-ssh-2022.x": frozenset(
        {
            "msad.computer.delete",
            "msad.computer.unjoin",
            "msad.domain.password-policy.set",
            "msad.group.delete",
            "msad.group.remove-member",
            "msad.user.delete",
            "msad.user.disable",
            "msad.user.set-password",
        }
    ),
    "mssql-tds-2022.x": frozenset(
        {
            "mssql.backup.database",
            "mssql.backup.restore",
            "mssql.databases.drop",
        }
    ),
    "pfsense-ssh-2.7": frozenset(
        {
            "pfsense.openvpn.user.delete",
            "pfsense.route.static.add",
            "pfsense.user.disable",
        }
    ),
    "phpipam-rest-1.x": frozenset(
        {
            "phpipam.address.release",
        }
    ),
    "policy-registry-1.x": frozenset(
        {
            "policy.apply",
            "policy.classify",
        }
    ),
    "proxmox-api-8.x": frozenset(
        {
            "proxmox.api.write",
        }
    ),
    "rke2-ssh-1.x": frozenset(
        {
            "rke2.node.config.update",
            "rke2.token.rotate",
        }
    ),
    "secret-broker-1.x": frozenset(
        {
            "secret.handoff.import",
            "secret.move",
        }
    ),
    "spaces-records-1.x": frozenset(
        {
            "spaces.import",
            "spaces.member.disable",
        }
    ),
    "targets-registry-1.x": frozenset(
        {
            "targets.remove",
            "targets.update",
        }
    ),
    "topology-graph-1.x": frozenset(
        {
            "topology.annotate",
            "topology.bulk_import",
            "topology.create_node",
            "topology.delete_node",
            "topology.unannotate",
        }
    ),
    "vault-1.x": frozenset(
        {
            "vault.auth.approle.delete",
            "vault.auth.jwt.role.write",
            "vault.auth.userpass.delete",
            "vault.auth.userpass.disable",
            "vault.auth.userpass.update_password",
            "vault.auth.userpass.write",
            "vault.identity.entity.write",
            "vault.identity.entity_alias.write",
            "vault.identity.group.delete",
            "vault.identity.group.write",
            "vault.identity.oidc.key.delete",
            "vault.identity.oidc.role.delete",
            "vault.kv.delete",
            "vault.kv.folder.delete",
            "vault.kv.generate",
            "vault.kv.patch",
            "vault.kv.put",
            "vault.sys.policy.delete",
            "vault.sys.policy.write",
            "vault.token.create_and_store",
            "vault.token.revoke_accessor",
            "vault.token.role.write",
        }
    ),
    "winsrv-ssh-2022.x": frozenset(
        {
            "winsrv.feature.remove",
            "winsrv.localuser.delete",
            "winsrv.localuser.set",
            "winsrv.power.shutdown",
            "winsrv.service.stop",
            "winsrv.storage.disk.format",
            "winsrv.time.set",
        }
    ),
    "wsfc-ssh-2022.x": frozenset(
        {
            "wsfc.nodes.evict",
        }
    ),
}

_MOVES_WITH_SWITCH: Final[dict[str, frozenset[str]]] = {}

#: Each pinned operation with the one level and approval mark it registers
#: with: ``(connector id, operation id) -> (level, requires_approval)``. The
#: pin holds at any level, below, at or above the table. Any other level or
#: mark leaves the operation out.
AS_ON_MAIN: Final[Mapping[ExceptionKey, tuple[str, bool]]] = MappingProxyType(
    {(connector, op_id): pin for connector, ops in _PINS.items() for op_id, pin in ops.items()}
)

#: The table gives ``destructive``, but the operation has no preview that
#: gives a blast-radius statement, and MEHO refuses every ``destructive``
#: call without one. An operation here that is not in :data:`AS_ON_MAIN`
#: may register at ``dangerous`` with ``requires_approval=True``, and at no
#: other level below the table.
NO_BLAST_RADIUS_PREVIEW_YET: Final[frozenset[ExceptionKey]] = frozenset(
    (connector, op_id) for connector, ops in _NO_PREVIEW.items() for op_id in ops
)

#: Operations without an approval mark whose higher level from the table
#: would make calls wait. Empty since the switch to the new policy model:
#: those operations now register at the table's level. The list only loses
#: entries, so it stays empty.
MOVES_WITH_SWITCH: Final[frozenset[ExceptionKey]] = frozenset(
    (connector, op_id) for connector, ops in _MOVES_WITH_SWITCH.items() for op_id in ops
)


def member_rows() -> list[dict[str, str]]:
    """Every member of the three lists: its connector id, op id and list name, sorted."""
    lists: dict[str, frozenset[ExceptionKey]] = {
        "AS_ON_MAIN": frozenset(AS_ON_MAIN),
        "MOVES_WITH_SWITCH": MOVES_WITH_SWITCH,
        "NO_BLAST_RADIUS_PREVIEW_YET": NO_BLAST_RADIUS_PREVIEW_YET,
    }
    return sorted(
        (
            {"connector_id": connector, "op_id": op_id, "list": name}
            for name, keys in lists.items()
            for connector, op_id in keys
        ),
        key=lambda row: (row["connector_id"], row["op_id"], row["list"]),
    )


def render_members() -> str:
    """The text of ``backend/tests/snapshots/level_exceptions.json``: one member on each line."""
    lines = [json.dumps(row, sort_keys=True) for row in member_rows()]
    return "[\n" + ",\n".join(f"  {line}" for line in lines) + "\n]\n"
