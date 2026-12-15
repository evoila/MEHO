# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Demo-data seeder for the local UI-dev loop.

Fills the dev database with realistic-looking governance traffic so the
operator console can be judged against content instead of empty states:

* 4 ``targets`` rows (vCenter / K8s / Vault / Hetzner Robot),
* ~33 ``graph_node`` + ~44 ``graph_edge`` rows (a small but believable
  DC topology: hosts, VMs, datastores, VLANs, namespaces, pods),
* ~60 ``audit_log`` rows spread over the last 24 h: every op_class and
  ok/error/denied statuses. Operations are recorded in the audit log
  only, as in production; the dashboard's "Recent operations", the
  per-connector list and the Audit page read them from there.
* a few agent announcements on Broadcast, published with the real
  :func:`~meho_backplane.broadcast.publisher.publish_agent_announcement`
  by the fictional ``agent:*`` principals. Each has a fixed
  ``idempotency_key``, so a second run replays them instead of adding
  copies. They are stored in the archive first; without a running
  Valkey the stream wake-up fails soft (``delivery_pending``) and the
  Broadcast page still shows them. The page shows the last
  ``BROADCAST_RETENTION_HOURS`` (24 h by default), so after a day use
  ``--reset`` to bring them back.

Everything is tagged ``discovered_by="dev-seed"`` (nodes/edges) or uses
the fictional ``*@example.test`` / ``agent:*`` principals (audit rows,
announcements), so ``--reset`` can cleanly remove it all.

Usage (from ``backend/``, env sourced like devserver, after
``bash dev/run.sh`` has migrated the database):

    set -a; source dev/.env.dev; set +a
    uv run python -m dev.seed_demo            # one-shot seed (idempotent)
    uv run python -m dev.seed_demo --reset    # wipe dev-seed data, re-seed
    uv run python -m dev.seed_demo --live     # + one audit row every 3-5 s

Never deployed; lives outside ``src/`` like ``devserver.py``.
"""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import random
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from decimal import Decimal

from dev.tenant import dev_tenant_id
from sqlalchemy import delete, select

from meho_backplane.auth.agent_admission import AgentAdmission
from meho_backplane.broadcast.agent_events import PlannedOpClass
from meho_backplane.broadcast.announcement_claims import Phase, build_trusted_announcement
from meho_backplane.broadcast.client import dispose_broadcast_client
from meho_backplane.broadcast.events import classify_op
from meho_backplane.broadcast.publisher import publish_agent_announcement
from meho_backplane.db.engine import dispose_engine, get_sessionmaker
from meho_backplane.db.models import (
    AgentAnnouncement,
    AuditEventClass,
    AuditLog,
    GraphEdge,
    GraphNode,
    Target,
)

SEED_SOURCE = "dev-seed"

# Fictional principals — doubles as the --reset selector for audit rows.
HUMANS = (
    ("amira.ops@example.test", "Amira Rahman"),
    ("jonas.sre@example.test", "Jonas Keller"),
    ("mila.net@example.test", "Mila Petrov"),
)
AGENTS = (
    ("agent:vm-rightsizer", "VM Rightsizer"),
    ("agent:patch-scout", "Patch Scout"),
    ("agent:cert-rotator", "Cert Rotator"),
)
ALL_PRINCIPAL_SUBS = tuple(s for s, _ in HUMANS + AGENTS)

TARGETS = (
    ("vcenter-fra1", "vmware-vcenter", "vcenter.fra1.example.test"),
    ("k8s-prod", "kubernetes", "k8s-api.fra1.example.test"),
    ("vault-core", "vault", "vault.fra1.example.test"),
    ("hrobot-fra", "hetzner-robot", "robot-ws.your-server.de"),
)

HOSTS = ("esx-fra1-01", "esx-fra1-02", "esx-fra1-03", "esx-fra1-04")
VMS = (
    "web-prod-01", "web-prod-02", "api-prod-01", "api-prod-02",
    "db-prod-01", "cache-prod-01", "web-staging-01", "db-staging-01",
    "ci-runner-01", "ci-runner-02", "monitor-01", "backup-gw-01",
)
DATASTORES = ("ds-nvme-01", "ds-nvme-02", "ds-hdd-archive")
NETWORKS = ("vlan-mgmt", "vlan-prod", "vlan-staging")
NAMESPACES = ("meho-system", "ingress", "observability")
PODS = ("meho-backplane-7d9f", "meho-broadcast-2k1x")
SERVICES = ("meho-backplane-svc", "grafana-svc")

# (op_id, method, path, target_name, raw_params)
OP_TEMPLATES: tuple[tuple[str, str, str, str | None, dict[str, object]], ...] = (
    ("vsphere.vm.list", "POST", "/mcp", "vcenter-fra1", {"datacenter": "fra1", "limit": 200}),
    ("vsphere.vm.info", "POST", "/mcp", "vcenter-fra1", {"vm": "web-prod-01"}),
    ("vsphere.datastore.info", "POST", "/mcp", "vcenter-fra1", {"datastore": "ds-nvme-01"}),
    ("vsphere.vm.create", "POST", "/api/v1/operations/call", "vcenter-fra1",
     {"name": "ci-runner-03", "cpu": 4, "memory_gb": 8, "datastore": "ds-nvme-02"}),
    ("vsphere.vm.update", "POST", "/api/v1/operations/call", "vcenter-fra1",
     {"vm": "cache-prod-01", "memory_gb": 16}),
    ("GET:/api/v2.0/systeminfo", "POST", "/mcp", "hrobot-fra", {}),
    ("k8s.deployment.update", "POST", "/mcp", "k8s-prod",
     {"namespace": "meho-system", "deployment": "meho-backplane", "replicas": 3}),
    ("k8s.pod.list", "POST", "/mcp", "k8s-prod", {"namespace": "observability"}),
    ("vault.kv.read", "POST", "/mcp", "vault-core", {"mount": "kv", "path": "meho/db-creds"}),
    ("harbor.robot.create", "POST", "/api/v1/operations/call", None,
     {"project": "meho", "name": "ci-pull"}),
    ("audit.query", "POST", "/mcp", None, {"since": "-24h", "op_class": "write"}),
    ("meho_broadcast_announce", "POST", "/mcp", None,
     {"activity": "draining esx-fra1-02 for firmware update", "scope": "tenant"}),
    ("hetzner.server.reset", "POST", "/api/v1/operations/call", "hrobot-fra",
     {"server_number": 2104923, "type": "hw"}),
)

_RESULT_CHOICES = ("ok",) * 10 + ("error", "error") + ("denied",)


@dataclass(frozen=True)
class _Announcement:
    """One step of a fictional agent's claim on Broadcast."""

    agent: str
    key: str
    phase: Phase
    activity: str
    targets: tuple[str, ...]
    planned_op_class: PlannedOpClass | None
    ttl_minutes: int | None
    age: timedelta


# Steps of one claim share the key prefix; a completion continues the
# start before it with the same prefix. Keys are fixed so a second run
# replays the stored steps instead of opening new claims.
ANNOUNCEMENTS: tuple[_Announcement, ...] = (
    _Announcement(
        agent="agent:patch-scout",
        key="dev-seed:patch-scout:esx-fra1-02-firmware",
        phase="start",
        activity="draining esx-fra1-02 for a firmware update; VMs move to esx-fra1-01 and -03",
        targets=("vcenter-fra1",),
        planned_op_class="write",
        ttl_minutes=120,
        age=timedelta(hours=3),
    ),
    _Announcement(
        agent="agent:patch-scout",
        key="dev-seed:patch-scout:esx-fra1-02-firmware",
        phase="completion",
        activity="esx-fra1-02 is back in the cluster with the new firmware; VMs rebalanced",
        targets=("vcenter-fra1",),
        planned_op_class=None,
        ttl_minutes=None,
        age=timedelta(hours=2, minutes=10),
    ),
    _Announcement(
        agent="agent:vm-rightsizer",
        key="dev-seed:vm-rightsizer:prod-memory-review",
        phase="start",
        activity="reviewing memory on cache-prod-01 and api-prod-0*; any resize goes to approval",
        targets=("vcenter-fra1",),
        planned_op_class="read",
        ttl_minutes=240,
        age=timedelta(minutes=40),
    ),
    _Announcement(
        agent="agent:cert-rotator",
        key="dev-seed:cert-rotator:ingress-tls",
        phase="start",
        activity="rotating the ingress TLS certificates in k8s-prod; issuer key from vault-core",
        targets=("k8s-prod", "vault-core"),
        planned_op_class="credential_read",
        ttl_minutes=60,
        age=timedelta(minutes=8),
    ),
)
AGENT_SUBS = tuple(s for s, _ in AGENTS)


def _build_audit_row(
    tenant_id: uuid.UUID,
    rng: random.Random,
    occurred_at: datetime,
    target_ids: dict[str, uuid.UUID],
) -> AuditLog:
    """One audit row from a template, shaped like a dispatcher row.

    A ran operation (ok or error) is an ``operation_execution`` row, the
    class the dashboard's "Recent operations" and the per-connector list
    read. A denied call is a ``policy_decision`` row: the gate stopped it
    before it ran, so it shows on the Audit page only. Like the
    dispatcher, the payload carries a hash of the parameters, not the
    parameters.
    """
    op_id, method, path, target_name, raw_params = rng.choice(OP_TEMPLATES)
    sub, name = rng.choice(HUMANS + AGENTS)
    result_status = rng.choice(_RESULT_CHOICES)
    status_code = {"ok": 200, "error": 502, "denied": 403}[result_status]
    event_class = (
        AuditEventClass.POLICY_DECISION
        if result_status == "denied"
        else AuditEventClass.OPERATION_EXECUTION
    )
    params_hash = hashlib.sha256(json.dumps(raw_params, sort_keys=True).encode()).hexdigest()
    return AuditLog(
        id=uuid.uuid4(),
        event_class=event_class,
        occurred_at=occurred_at,
        operator_sub=sub,
        method=method,
        path=path,
        status_code=status_code,
        request_id=uuid.uuid4(),
        duration_ms=Decimal(str(round(rng.uniform(8, 900), 1))),
        payload={
            "op_id": op_id,
            "op_class": classify_op(op_id),
            "result_status": result_status,
            "principal_name": name,
            "params_hash": params_hash,
        },
        tenant_id=tenant_id,
        target_id=target_ids.get(target_name) if target_name else None,
    )


async def _target_ids(maker, tenant_id: uuid.UUID) -> dict[str, uuid.UUID]:
    """The ids of the seeded targets, by name."""
    async with maker() as session:
        rows = await session.execute(
            select(Target.name, Target.id).where(
                Target.tenant_id == tenant_id,
                Target.name.in_(tuple(n for n, _, _ in TARGETS)),
            )
        )
        return dict(rows.tuples().all())


async def _reset(maker, tenant_id: uuid.UUID) -> None:
    """Delete what the seeder wrote, in the database only.

    The stream ``meho:feed:{tenant_id}`` is left alone: it only wakes
    live watchers, and readers read the announcement archive. Deleting it
    would also drop the wake-ups of announcements the seeder did not write.
    """
    async with maker() as session, session.begin():
        await session.execute(
            delete(GraphEdge).where(
                GraphEdge.tenant_id == tenant_id,
                GraphEdge.discovered_by == SEED_SOURCE,
            )
        )
        await session.execute(
            delete(GraphNode).where(
                GraphNode.tenant_id == tenant_id,
                GraphNode.discovered_by == SEED_SOURCE,
            )
        )
        await session.execute(
            delete(AuditLog).where(
                AuditLog.tenant_id == tenant_id,
                AuditLog.operator_sub.in_(ALL_PRINCIPAL_SUBS),
            )
        )
        await session.execute(
            delete(AgentAnnouncement).where(
                AgentAnnouncement.tenant_id == tenant_id,
                AgentAnnouncement.owner_sub.in_(AGENT_SUBS),
            )
        )
        await session.execute(
            delete(Target).where(
                Target.tenant_id == tenant_id,
                Target.name.in_(tuple(n for n, _, _ in TARGETS)),
            )
        )
    print("[seed] reset complete")


async def _already_seeded(maker, tenant_id: uuid.UUID) -> bool:
    async with maker() as session:
        row = await session.execute(
            select(GraphNode.id)
            .where(
                GraphNode.tenant_id == tenant_id,
                GraphNode.discovered_by == SEED_SOURCE,
            )
            .limit(1)
        )
        return row.first() is not None


async def _seed_topology(maker, tenant_id: uuid.UUID, rng: random.Random, now: datetime) -> int:
    """Insert targets + graph nodes + edges; return the node count."""
    node_ids: dict[str, uuid.UUID] = {}

    async with maker() as session, session.begin():
        target_ids: dict[str, uuid.UUID] = {}
        for tname, product, host in TARGETS:
            target = Target(
                id=uuid.uuid4(),
                tenant_id=tenant_id,
                name=tname,
                product=product,
                host=host,
                port=443,
                fqdn=host,
            )
            session.add(target)
            target_ids[tname] = target.id

        def add_node(kind: str, name: str, props: dict[str, object], target: str | None = None) -> None:
            # Explicit id: the uuid4 column default only fires at INSERT,
            # so reading node.id pre-flush would hand the edges None.
            node = GraphNode(
                id=uuid.uuid4(),
                tenant_id=tenant_id,
                kind=kind,
                name=name,
                target_id=target_ids.get(target) if target else None,
                properties=props,
                discovered_by=SEED_SOURCE,
                first_seen=now - timedelta(days=rng.randint(7, 90)),
                last_seen=now - timedelta(minutes=rng.randint(1, 120)),
            )
            session.add(node)
            node_ids[f"{kind}:{name}"] = node.id

        for tname, product, _host in TARGETS:
            add_node("target", tname, {"product": product}, target=tname)
        for h in HOSTS:
            add_node("host", h, {"cpu_cores": 64, "memory_gb": 512, "vendor": "Supermicro"}, "vcenter-fra1")
        for vm in VMS:
            add_node(
                "vm", vm,
                {"cpu": rng.choice((2, 4, 8)), "memory_gb": rng.choice((4, 8, 16, 32)),
                 "power_state": "poweredOn" if rng.random() > 0.1 else "poweredOff"},
                "vcenter-fra1",
            )
        for ds in DATASTORES:
            add_node("datastore", ds, {"capacity_tb": rng.choice((2, 4, 8)), "type": "vmfs"}, "vcenter-fra1")
        for net in NETWORKS:
            add_node("network", net, {"vlan_id": rng.randint(10, 400)}, "vcenter-fra1")
        for ns in NAMESPACES:
            add_node("namespace", ns, {}, "k8s-prod")
        for pod in PODS:
            add_node("pod", pod, {"phase": "Running"}, "k8s-prod")
        for svc in SERVICES:
            add_node("service", svc, {"type": "ClusterIP"}, "k8s-prod")

        await session.flush()

        def add_edge(from_key: str, to_key: str, kind: str) -> None:
            session.add(
                GraphEdge(
                    tenant_id=tenant_id,
                    from_node_id=node_ids[from_key],
                    to_node_id=node_ids[to_key],
                    kind=kind,
                    # CHECK ck_graph_edge_source only allows auto|curated;
                    # discovered_by carries the dev-seed marker instead.
                    source="curated",
                    discovered_by=SEED_SOURCE,
                    first_seen=now - timedelta(days=rng.randint(7, 60)),
                    last_seen=now - timedelta(minutes=rng.randint(1, 120)),
                )
            )

        for i, vm in enumerate(VMS):
            add_edge(f"vm:{vm}", f"host:{HOSTS[i % len(HOSTS)]}", "runs-on")
            add_edge(f"vm:{vm}", f"datastore:{DATASTORES[i % len(DATASTORES)]}", "mounts")
        for vm in ("web-prod-01", "web-prod-02", "api-prod-01", "api-prod-02", "db-prod-01", "cache-prod-01"):
            add_edge(f"vm:{vm}", "network:vlan-prod", "routes-via")
        for vm in ("web-staging-01", "db-staging-01"):
            add_edge(f"vm:{vm}", "network:vlan-staging", "routes-via")
        for h in HOSTS:
            add_edge(f"host:{h}", "target:vcenter-fra1", "belongs-to")
            add_edge(f"host:{h}", "network:vlan-mgmt", "routes-via")
        for ns in NAMESPACES:
            add_edge(f"namespace:{ns}", "target:k8s-prod", "belongs-to")
        for pod in PODS:
            add_edge(f"pod:{pod}", "namespace:meho-system", "belongs-to")
        add_edge("service:meho-backplane-svc", "pod:meho-backplane-7d9f", "depends-on")
        add_edge("service:grafana-svc", "namespace:observability", "belongs-to")
        add_edge("target:k8s-prod", "target:vault-core", "authenticates-via")
        add_edge("vm:db-prod-01", "vm:backup-gw-01", "backed-up-by")

    return len(node_ids)


async def _seed_traffic(maker, tenant_id: uuid.UUID, rng: random.Random, now: datetime) -> int:
    """Insert audit rows over the last 24 h; return the row count.

    Chronological, so the audit history reads naturally top-to-bottom.
    """
    target_ids = await _target_ids(maker, tenant_id)
    offsets = sorted(rng.uniform(0, 24 * 3600) for _ in range(60))
    async with maker() as session, session.begin():
        for off in offsets:
            occurred_at = now - timedelta(seconds=24 * 3600 - off)
            session.add(_build_audit_row(tenant_id, rng, occurred_at, target_ids))
    return len(offsets)


async def _seed_announcements(tenant_id: uuid.UUID, now: datetime) -> int:
    """Publish :data:`ANNOUNCEMENTS`; return how many were new.

    Safe to run again: a step whose key is stored replays, and a
    completion continues the claim its start was stored with.
    """
    claims: dict[str, uuid.UUID | None] = {}
    written = 0
    for step in ANNOUNCEMENTS:
        key = f"{step.key}:{step.phase}"
        admission = AgentAdmission(
            source="agent_principal",
            owner_sub=step.agent,
            principal_sub=step.agent,
            actor_sub=None,
            run_id=None,
            work_ref=None,
        )
        event = build_trusted_announcement(
            admission,
            tenant_id=tenant_id,
            activity=step.activity,
            target=step.targets[0] if len(step.targets) == 1 else None,
            targets=list(step.targets),
            scope=None,
            planned_op_class=step.planned_op_class,
            ttl_minutes=step.ttl_minutes,
            work_ref=None,
            run_id=None,
            phase=step.phase,
            claim_id=claims.get(step.key),
            idempotency_key=key,
            ts=now - step.age,
        )
        result = await publish_agent_announcement(event, idempotency_key=key)
        claims[step.key] = result.event.claim_id
        if not result.replayed:
            written += 1
    return written


async def _seed(maker, tenant_id: uuid.UUID, rng: random.Random) -> None:
    now = datetime.now(UTC)
    node_count = await _seed_topology(maker, tenant_id, rng, now)
    row_count = await _seed_traffic(maker, tenant_id, rng, now)
    print(f"[seed] {len(TARGETS)} targets, {node_count} nodes, ~44 edges, {row_count} audit rows")


async def seed_demo(maker, *, reset: bool = False) -> uuid.UUID:
    """Seed the ``default`` tenant; return its id.

    Topology and audit rows are written once (``reset`` deletes them
    first). The announcements are published on every run; their fixed
    keys keep them from repeating.
    """
    async with maker() as session:
        tenant_id = await dev_tenant_id(session)
    if reset:
        await _reset(maker, tenant_id)
    if await _already_seeded(maker, tenant_id):
        print("[seed] already seeded (use --reset to re-seed)")
    else:
        await _seed(maker, tenant_id, random.Random(42))
    announced = await _seed_announcements(tenant_id, datetime.now(UTC))
    print(f"[seed] {announced} new of {len(ANNOUNCEMENTS)} agent announcements")
    return tenant_id


async def _live(maker, tenant_id: uuid.UUID, rng: random.Random) -> None:
    """Add one audit row every 3-5 s; "Recent operations" refreshes every 5 s."""
    print("[seed] live mode: one audit row every 3-5 s (Ctrl-C to stop)")
    target_ids = await _target_ids(maker, tenant_id)
    while True:
        row = _build_audit_row(tenant_id, rng, datetime.now(UTC), target_ids)
        async with maker() as session, session.begin():
            session.add(row)
        payload = row.payload
        print(
            f"[live] {payload['op_id']} ({payload['op_class']}/{payload['result_status']}) "
            f"by {row.operator_sub}"
        )
        await asyncio.sleep(rng.uniform(3, 5))


async def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--reset", action="store_true", help="delete dev-seed data first, then re-seed")
    parser.add_argument("--live", action="store_true", help="then add an audit row every 3-5 s")
    args = parser.parse_args()

    maker = get_sessionmaker()
    try:
        tenant_id = await seed_demo(maker, reset=args.reset)
        if args.live:
            await _live(maker, tenant_id, random.Random())
    except KeyboardInterrupt:
        pass
    finally:
        await dispose_engine()
        await dispose_broadcast_client()


if __name__ == "__main__":
    asyncio.run(main())
