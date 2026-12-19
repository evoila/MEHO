# Query your topology graph

Before you delete a namespace, detach a datastore, or shut down a host,
one question matters more than any other: **what else breaks?** MEHO
answers it from a tenant-scoped **topology graph** — nodes (the
resources it knows about) joined by directed edges (the dependencies
between them). One meta-tool, `query_topology`, walks that graph in
every direction an operator or agent needs: what depends on a resource
(the blast-radius check), what a resource depends on, the route between
two resources, and the graph's change history.

This guide covers the model, how tenant scoping keeps it isolated, the
traversals you will actually run, and how a resource gets *into* the
graph in the first place.

!!! note "Taking the tool off the default MCP tool list"

    Every MCP session lists `query_topology` by default. If your agents
    do not use it, set `MCP_TOPOLOGY_OFF_DEFAULT_LIST=true` on the
    backplane (on a Helm install, through `extraEnv`). Then a session
    lists and calls it only when it asks for the `mcp:admin` scope
    (`MEHO_MCP_SCOPES=mcp:admin` in the Claude Code plugin, or the
    `scopes` setting of the `.mcpb` bundle). This makes the tool list of
    every other session shorter. The CLI and REST routes do not change.

!!! note "Estate-graph features (`TOPOLOGY_ESTATE_GRAPH`, off by default)"

    Set `TOPOLOGY_ESTATE_GRAPH=true` on the backplane to enable the
    cross-connector estate graph: canonical identity indexing
    (`graph_node_identity`), cross-target auto-stitching (matched on strong
    hardware/UUID/MAC/FQDN identities — never on IP address alone), passive
    harvesting on non-secret reads, Proxmox VE and Keycloak topology
    populators, `query_topology` `search` / `inspect` / `impact` facets
    (bounded via `result_query` handles), `meho_topology_refresh` on the
    elevated MCP surface, `graph_node` / `graph_node_id` inputs on
    `meho_sensor_create`, and target-scoped `topology_impact` advisories in
    `preview_operation` and the Approval Review modal. With the switch off
    (the default), agent tool lists, `query_topology` traversal outputs,
    `preview_operation` responses, and the approval modal stay unchanged.

!!! note "Prerequisites, roles, and maturity"

    - A running backplane and an authenticated session
      ([Connect clients](../clients/index.md)).
    - Reads (`dependents`, `dependencies`, `path`, `list-edges`,
      `timeline`, `diff`, `history`) need the **operator** role.
      Curated writes (`annotate`, `unannotate`, `bulk-import`, and the
      MCP tool `meho_topology_create_node`) need **tenant_admin**.
    - Topology is **Beta** — see the
      [feature-maturity index](../reference/maturity.md#topology) for
      the road to GA. The load-bearing gap today: **automatic
      discovery is Kubernetes-only**, so a freshly registered vCenter
      or Vault target starts *untracked* until you annotate it (see
      [Getting resources into the graph](#getting-resources-into-the-graph)).

## The model

A node is a resource — a `target`, a `vm`, a `host`, a `namespace`, a
`datastore`. An edge is a directed dependency:

> An edge `from --kind--> to` reads **"`from` depends on `to`"**. A
> `vm` `runs-on` a `host` means the vm depends on the host.

That one rule fixes the direction of every traversal:

| You want | Traversal | Reads as |
|---|---|---|
| What breaks if I remove X | **dependents** (reverse) | everything that depends on X |
| What X needs to function | **dependencies** (forward) | everything X depends on |
| Is X connected to Y at all | **path** (undirected) | shortest hop chain, either direction |

Every node carries a `source`: **`auto`** (discovered by a probe) or
**`curated`** (asserted by an operator, or promoted from auto). A
refresh never overwrites a curated node — operator intent outranks the
probe's view. Well-known edge kinds include `runs-on`, `mounts`,
`routes-through`, and `belongs-to`; the vocabulary is open (any
lowercase slug), so connectors and operators can name relationships the
core set doesn't.

## Tenant scoping is structural, not a filter

`query_topology` takes **no tenant argument**. The traversal filters
`graph_node.tenant_id` and `graph_edge.tenant_id` against your JWT's
tenant in both the anchor lookup and every recursive step, so a
cross-tenant read is not "denied" — it is *unrepresentable*. A name
that exists only in another tenant reads exactly like a name that
exists nowhere: the untracked answer, never another tenant's graph.

## The surface at a glance

`query_topology` is **parametric**: one `kind` argument selects the
read shape. There is deliberately no `topology.dependents` tool and no
`list_edges` tool — that would be the per-op-tool anti-pattern. The CLI
splits the same shapes into named verbs.

| Read shape | MCP (`query_topology`) | CLI |
|---|---|---|
| Reverse closure (blast radius) | `{kind: "dependents", target}` | `meho topology dependents <name>` |
| Forward closure | `{kind: "dependencies", target}` | `meho topology dependencies <name>` |
| Shortest path | `{kind: "path", from_name, to_name}` | `meho topology path <from> <to>` |
| Flat edge listing | `{kind: "edges", ...}` | `meho topology list-edges` |
| Change feed (tenant-wide) | `{kind: "timeline", since}` | `meho topology timeline` |
| Net delta (two timestamps) | `{kind: "diff", ts1, ts2}` | `meho topology diff <ts1> <ts2>` |
| Per-resource history | `{kind: "history", target}` | `meho topology history <name>` |

## Blast radius: `dependents`

The one you run before anything destructive. "Is it safe to delete
`customer-a-prod`?"

```bash
meho topology dependents customer-a-prod
```

The anchor itself is **row 0** of the result, depth-ordered outward.
So a one-row answer means *"tracked, and nothing depends on it"* — a
genuine green light — while an empty/untracked answer means the graph
has no signal at all (a very different thing; see the failure table).

The agent surface returns the same walk as a flat list of
`TopologyNode` rows:

```json
{
  "kind": "dependents",
  "nodes": [
    {"id": "…", "kind": "namespace", "name": "customer-a-prod",
     "source": "auto", "depth": 0, "via_edge_kind": null,
     "parent_node_id": null, "via_edge_id": null},
    {"id": "…", "kind": "service", "name": "checkout",
     "source": "auto", "depth": 1, "via_edge_kind": "belongs-to",
     "parent_node_id": "…", "via_edge_id": "…"}
  ]
}
```

Each non-root node carries `parent_node_id` and `via_edge_id` — the
node it hangs off and the exact edge walked — so the whole dependency
**chain** reconstructs from the flat list without a second call. Scope
the walk with `--depth N` (default 16, ceiling 64) and
`--kind <edge_kind>` to follow one relationship kind only.

Over MCP the walk also stops at a node limit (2000), a byte limit
(4 MiB) and a time limit (5 s). Every answer has a `completeness`
block:

- `state: complete` — every node is in the answer.
- `state: incomplete` — a limit cut the answer. You have the first part,
  in `(depth, name, id)` order. `limits_hit` says which limit, for
  example `hop_limit` (more nodes exist past `depth`).
- `state: unavailable` — no nodes can be read, for example because the
  walk ran out of time. If even the lookup of the start node ran out of
  time, the answer has no `root` block.

The whole walk reads one state of the graph, so a refresh that lands
while the walk runs does not mix into the answer.

Do not read an `incomplete` or `unavailable` answer as everything that
is affected. `guidance` says how to narrow the query. A large answer
has no inline `nodes`: it has a `handle`, and you read the rows with
`result_query`. `history` answers work the same way.

`dependencies` is the mirror image — same shape, same flags, forward
direction:

```bash
meho topology dependencies checkout --kind runs-on
```

## Reachability: `path`

"Is there any route from this ingress to that datastore?" Path search
is **undirected** (it walks edges both ways) and unweighted, so it
follows connectivity rather than edge orientation:

```bash
meho topology path ingress-web datastore-ssd-01
# ingress/ingress-web -> service/checkout -> vm/app-1 -> host/esx-3 (3 hops)
```

Unreachable within the hop budget (`--max-hops`, default 8, ceiling 32)
is a **valid answer, not an error**:

```bash
meho topology path ingress-web datastore-cold-99
# no path from "ingress-web" to "datastore-cold-99" within the hop budget
```

Over MCP the answer carries a `status`: `found` (with the path),
`no_route` (both ends exist, but no route within `max_hops`) or
`node_untracked` (an end is not in your tenant's graph). The CLI and
REST answer `null` / "no path" for both of the last two. A
`TopologyPath` carries `nodes` (ordered `from` → `to`) and
`total_hops`.

## Surveying and change history

`list-edges` is the flat inventory of relationships — filterable by
`--kind`, `--source curated|auto`, endpoints (`--from` / `--to`), and
`--conflicts` (edges where a curated annotation contradicts a
probe-derived one and needs review):

```bash
meho topology list-edges --source curated
meho topology list-edges --conflicts        # what needs an operator's eye
```

The G9.3 history trio answers "what changed, and when":

```bash
meho topology timeline --since 24h          # tenant-wide change feed
meho topology diff 2026-07-31T09:00:00Z 2026-07-31T11:00:00Z
meho topology history checkout --include-edges
```

`timeline` is cursor-paginated (a non-null `next_cursor` means more
rows); `diff` is the net per-resource delta between two timestamps
(hard-capped at 1000 entries with a "narrow the window" hint); `history`
carries the full `snapshot.before` / `snapshot.after` per row for
forensic "what was the exact state before this change?" questions.

## Operator Console graph view (Topology UI v2)

In the web console (`/ui/topology?view=graph`), the Cytoscape graph adds
interactive controls for larger multi-target estates and visual drift:

- **Large-estate LOD auto-collapse:** LOD means "level of detail": a large
  map shows less detail at first. When an estate renders 60 or more nodes
  across multiple targets (and no overlay, drift window, or `?selected=` focus
  is active), targets auto-collapse into per-target summary cards showing live
  asset counts, health rollups, and cross-target summary links. Click a card to
  expand that target, double-click an expanded target container to collapse it
  again, or use **Collapse targets / Expand targets**.
- **Quick-find:** Type a node name, kind, or target label in the canvas
  quick-find input and press **Enter** to center, select, and open its drawer
  (auto-expanding its target card if collapsed).
- **N-hop neighborhood & PNG export:** Select any node and click
  **Neighborhood** with `1`, `2`, `3`, or `All` hops to isolate its local
  subgraph alongside **Highlight affected**. Click **Export PNG** to download a
  high-resolution (`2x`) snapshot of the canvas.
- **Visual drift overlay (`?drift=`):** Pick a lookback preset (`1h`, `24h`,
  `7d`, `30d`) or pass an ISO-8601 timestamp (clamped to a 30-day lookback) to
  highlight **added** (green halo), **modified** (amber dashed halo, ignoring
  heartbeat-only `last_seen` bumps), and **removed** (red dashed ghost) nodes
  and edges. A ghost is a faded copy of a removed node or edge, so you can see
  what is gone. Active `?kind=` and `?q=` filters apply to removed ghost nodes as
  well.

## Getting resources into the graph

A resource has to be *in* the graph before a traversal can find it.
Two ways it gets there:

1. **Automatic discovery (Kubernetes only, today).** Probing a
   Kubernetes target populates its nodes and edges, and a background
   sweep keeps them fresh. Force a refresh on demand:

    ```bash
    meho topology refresh lab-rke2
    # nodes: +42 -0 ~3    edges: +51 -0 ~0    (1240 ms)
    ```

    A refresh against a **non-Kubernetes** target is a no-op *by
    coverage gap* — no populator ships for it yet — and the result
    says so, listing which products do have populators.

2. **Curated annotation (any resource).** For the relationships probes
   cannot infer — a vCenter that `belongs-to` a site, a Vault role a
   service `depends-on` — a tenant_admin asserts the edge by hand:

    ```bash
    meho topology annotate app-1 depends-on vault-role-app
    ```

    On an empty tenant, seed the endpoints first with the MCP tool
    `meho_topology_create_node` (annotate requires both endpoints to
    exist). It is an operator-plane tool: the MCP session needs the
    `mcp:admin` scope. The CLI has no verb for it. Curated edges are idempotent and survive every refresh.

This is why a sensor's investigator correlation, or a blast-radius
check, "degrades to per-sensor findings without topology anchors" on
non-k8s estates: until you annotate them, the graph has no edges to
walk.

!!! warning "An `awaiting_approval` on a topology write is by design"

    Curated writes carry `caution` classification. A tenant_admin in
    the operator console runs them at once. A write made with a token
    waits in the approval queue: an **agent** principal's annotate, and
    also `meho topology annotate`, `unannotate` and `bulk-import` (a
    `--dry-run` runs at once). The command prints the approval id;
    approving the request makes the change. See
    [Approvals and break-glass](approvals-and-break-glass.md).

## What can go wrong here

| Symptom | What it means | Fix |
|---|---|---|
| CLI: *"`X` is not tracked in the topology graph — run `meho topology refresh` or annotate"* (HTTP 404 `node_untracked`; MCP `{status: "node_untracked", nodes: []}`) | The anchor resolves to no node in your tenant. **Do not read this as "safe to delete"** — the call produced no blast-radius signal at all. Auto-discovery is k8s-only, so every non-k8s target starts here. | `meho topology refresh <target>` (k8s) or `meho topology annotate` the relationships (non-k8s). |
| *"node `X` is ambiguous across kinds: host, vm — re-run with `--node-kind`"* (HTTP 409) | The bare name maps to more than one node kind in the tenant. | Pin the anchor with `--node-kind <kind>` (CLI) / `node_kind` (MCP). Note `--kind` is the *edge* filter, not the anchor pin — it will not clear this. |
| `dependents` returns exactly one row | Not an error — that row is the anchor itself (depth 0). It means "tracked, nothing depends on it." | This is your green light for a destructive op. |
| `path` returns `null` / "no path" (CLI, REST) | Unreachable within `--max-hops`, a missing endpoint, or a cross-tenant endpoint — all the same answer on the CLI and REST. Over MCP, `status` tells `no_route` from `node_untracked`. | Raise `--max-hops`, or check the endpoint names exist (`meho topology list-edges`). |
| `refresh` reports all-zero counts with a "no populator" note | The target's product has no topology populator on this version — the refresh could never change anything. | Curate the edges by hand (`annotate`), or track the populator's issue from the note. |
| `403 insufficient_role` on `annotate` / `unannotate` | Curated writes need **tenant_admin**; your JWT is operator. | Use a tenant_admin session. |

**Next:** [Broadcast — cross-operator awareness](broadcast.md).
