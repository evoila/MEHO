// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 evoila Group
//
// Topology Cytoscape.js graph controller (Initiative #342; Task #881).
//
// Loaded via ``<script src=... defer>`` from ``topology/graph.html``'s
// ``{% block scripts %}`` (NOT inline) so a future nonce-based CSP needs
// no inline-script exception -- matching the chassis ``base.html``
// "zero inline script" posture.
//
// Responsibilities:
//   * Register the two extension layouts (``cose-bilkent`` /
//     ``dagre``) onto the global ``cytoscape`` factory once.
//     ``cytoscape.use(extension)`` is the official plugin API (see
//     https://js.cytoscape.org/#extensions).
//   * Read the server-emitted elements from the
//     ``#topology-graph-data`` data island (Jinja ``| tojson`` -- safe
//     for the script-element text context) and instantiate Cytoscape
//     into ``#cy``.
//   * On node tap, issue ``htmx.ajax`` GET
//     ``/ui/topology/node/<id>`` into ``#node-drawer`` (the same
//     drawer fragment the tabular view uses, per the T1 (#880)
//     contract). Center + visually select the tapped node.
//   * Layout-switcher: the ``#topology-graph-layout`` ``<select>``
//     drives ``cy.layout({name}).run()`` on change.
//   * Cross-link from the table: ``?selected=<id>`` lands as a
//     non-empty ``#topology-graph-selected`` island; on init the
//     controller centers + selects the matching node, then issues
//     the same drawer ``htmx.ajax`` as a tap would.
//   * Tabular cross-link: a tap also rewrites the page URL via
//     ``history.replaceState`` so a copy/paste reproduces the
//     selected node, AND the table-view link in the page header
//     picks up the latest selection without a re-render.
//
// All work happens on ``DOMContentLoaded`` so every vendored script
// in the ``defer`` chain has executed (the chain is order-load-
// bearing -- see VENDOR.md + graph.html script-block comments).

(function () {
  "use strict";

  // Per-tick wheel zoom step (#167). Cytoscape scales the per-tick zoom
  // exponent LINEARLY by this value (default 1.0), so bigger = more zoom
  // per scroll notch — there's no diminishing-returns ceiling until a
  // single tick would span the whole minZoom..maxZoom range (~80 here).
  // The original 0.2 was sluggish; 25.0 gives a large, brisk step per
  // scroll. This is the single knob to tune: raise for faster, lower for
  // gentler. (Any non-1.0 value emits Cytoscape's "custom wheel
  // sensitivity" console warning by design — expected, not a regression.)
  const WHEEL_SENSITIVITY = 25.0;

  function readJsonIsland(id) {
    const el = document.getElementById(id);
    if (!el) {
      return null;
    }
    try {
      return JSON.parse(el.textContent || "");
    } catch (e) {
      // A malformed island leaves the controller idle rather than
      // throwing during init -- the page still renders, the graph is
      // simply empty.
      return null;
    }
  }

  // The graph's colours come from the ``--meho-graph-*`` CSS variables in
  // styles.css, which have a light and a dark value. Cytoscape draws on a
  // canvas and cannot use CSS variables itself, so this reads the
  // computed value when it builds the style. The second argument is the
  // colour used when a variable is missing -- the light value, which is
  // what this script hard-coded before the dark theme.
  function graphColour(name, fallback) {
    const value = getComputedStyle(document.documentElement)
      .getPropertyValue("--meho-graph-" + name)
      .trim();
    return value || fallback;
  }

  // Cytoscape style sheet. Per-kind colours, labels, lines and borders
  // all go through ``graphColour`` so they follow the theme.
  function buildStyle() {
    return [
      {
        selector: "node",
        style: {
          "background-color": graphColour("node-fallback", "#6366f1"),
          "label": "data(name)",
          "color": graphColour("label", "#1f2937"),
          "font-size": 10,
          "text-valign": "bottom",
          "text-halign": "center",
          "text-margin-y": 4,
          "text-wrap": "ellipsis",
          "text-max-width": 100,
          "border-width": 1,
          "border-color": graphColour("node-border", "#1f2937"),
          "width": 28,
          "height": 28,
        },
      },
      // Per-kind shape/colour overrides. Cytoscape selectors match
      // the ``classes`` field on the element JSON
      // (see _node_to_cy_element).
      { selector: "node.kind-target", style: { "background-color": graphColour("target", "#0ea5e9"), "shape": "round-rectangle" } },
      { selector: "node.kind-vm", style: { "background-color": graphColour("vm", "#22c55e"), "shape": "ellipse" } },
      { selector: "node.kind-host", style: { "background-color": graphColour("host", "#f97316"), "shape": "rectangle" } },
      { selector: "node.kind-cluster", style: { "background-color": graphColour("cluster", "#a855f7"), "shape": "hexagon" } },
      { selector: "node.kind-datastore", style: { "background-color": graphColour("datastore", "#facc15"), "shape": "barrel" } },
      { selector: "node.kind-network", style: { "background-color": graphColour("network", "#14b8a6"), "shape": "diamond" } },
      { selector: "node.kind-gateway", style: { "background-color": graphColour("gateway", "#0284c7"), "shape": "pentagon", "width": 32, "height": 32 } },
      { selector: "node.kind-baremetal, node.kind-server", style: { "background-color": graphColour("baremetal", "#78716c"), "shape": "cut-rectangle", "width": 32, "height": 30 } },
      { selector: "node.kind-workload-domain", style: { "background-color": graphColour("workload-domain", "#7c3aed"), "shape": "round-hexagon", "width": 34, "height": 34 } },
      { selector: "node.kind-virtual-service, node.kind-load-balancer, node.kind-vip", style: { "background-color": graphColour("vip", "#06b6d4"), "shape": "vee", "width": 30, "height": 30 } },
      { selector: "node.kind-pool, node.kind-pool-member", style: { "background-color": graphColour("pool", "#0d9488"), "shape": "tag", "width": 26, "height": 26 } },
      { selector: "node.kind-appliance", style: { "background-color": graphColour("appliance", "#3b82f6"), "shape": "round-rectangle" } },
      { selector: "node.kind-security-agent, node.kind-backup-client", style: { "background-color": graphColour("agent", "#ec4899"), "shape": "octagon", "width": 26, "height": 26 } },
      // Compound target-group parent containers (client-side Group toggle)
      {
        selector: "node.group-container",
        style: {
          "background-color": graphColour("group-bg", "#64748b"),
          "background-opacity": 0.06,
          "border-width": 1.5,
          "border-style": "dashed",
          "border-color": graphColour("group-border", "#94a3b8"),
          "shape": "round-rectangle",
          "padding": "18px",
          "label": "data(name)",
          "font-size": 11,
          "font-weight": "bold",
          "text-valign": "top",
          "text-halign": "center",
          "text-margin-y": -6,
          "text-max-width": 220,
          "color": graphColour("label", "#334155"),
        },
      },
      // Collapsed target super-node (Large-Estate Scale LOD)
      {
        selector: "node.collapsed-group",
        style: {
          "background-color": graphColour("collapsed-bg", "#e2e8f0"),
          "border-width": 2.5,
          "border-style": "solid",
          "border-color": graphColour("collapsed-border", "#0ea5e9"),
          "shape": "round-rectangle",
          "width": "label",
          "height": 42,
          "padding": "14px",
          "label": "data(display_label)",
          "font-size": 11,
          "font-weight": "bold",
          "text-valign": "center",
          "text-halign": "center",
          "text-margin-y": 0,
          "text-max-width": 240,
          "color": graphColour("label", "#1f2937"),
        },
      },
      // Live sensor health rings (enabled unless sensors-hidden class is set)
      {
        selector: "node.health-ok.has-sensors",
        style: {
          "border-width": 3,
          "border-color": graphColour("health-ok", "#16a34a"),
        },
      },
      {
        selector: "node.health-warning",
        style: {
          "border-width": 4,
          "border-color": graphColour("health-warning", "#d97706"),
        },
      },
      {
        selector: "node.health-critical",
        style: {
          "border-width": 4.5,
          "border-color": graphColour("health-critical", "#dc2626"),
        },
      },
      {
        selector: "node.propagated",
        style: {
          "border-style": "dashed",
        },
      },
      {
        selector: "node.sensors-off",
        style: {
          "border-width": 1,
          "border-style": "solid",
          "border-color": graphColour("node-border", "#1f2937"),
        },
      },
      // Affected-systems / lens dimming & emphasis
      {
        selector: ".dimmed",
        style: {
          "opacity": 0.14,
        },
      },
      {
        selector: "node.impact-downstream",
        style: {
          "border-width": 4,
          "border-color": graphColour("impact-downstream", "#ea580c"),
          "border-style": "solid",
        },
      },
      {
        selector: "node.impact-upstream",
        style: {
          "border-width": 4,
          "border-color": graphColour("impact-upstream", "#2563eb"),
          "border-style": "solid",
        },
      },
      {
        selector: "edge.stitched",
        style: {
          "line-style": "dashed",
          "width": 2,
          "line-color": graphColour("stitched", "#4f46e5"),
          "target-arrow-color": graphColour("stitched", "#4f46e5"),
        },
      },
      {
        selector: "edge.impact-edge",
        style: {
          "width": 2.5,
          "line-color": graphColour("impact-downstream", "#ea580c"),
          "target-arrow-color": graphColour("impact-downstream", "#ea580c"),
        },
      },
      {
        selector: "node:selected",
        style: {
          "border-width": 3,
          "border-color": graphColour("selected", "#dc2626"),
        },
      },
      {
        selector: "edge",
        style: {
          "width": 1,
          "line-color": graphColour("edge", "#94a3b8"),
          "target-arrow-color": graphColour("edge", "#94a3b8"),
          "target-arrow-shape": "triangle",
          "curve-style": "bezier",
          "label": "data(kind)",
          "font-size": 8,
          "color": graphColour("edge-label", "#475569"),
          "text-background-color": graphColour("label-bg", "#f8fafc"),
          "text-background-opacity": 0.85,
          "text-background-padding": 2,
        },
      },
      // Edge overrides placed AFTER base edge so summary counts & drift win cleanly
      {
        selector: "edge.summary-edge",
        style: {
          "width": 2.5,
          "line-style": "dashed",
          "line-color": graphColour("stitched", "#4f46e5"),
          "target-arrow-color": graphColour("stitched", "#4f46e5"),
          "label": "data(summary_label)",
          "font-size": 9,
          "font-weight": "bold",
        },
      },
      {
        selector: "edge.drift-added",
        style: {
          "width": 2.5,
          "line-color": graphColour("drift-added", "#10b981"),
          "target-arrow-color": graphColour("drift-added", "#10b981"),
        },
      },
      {
        selector: "edge.drift-removed",
        style: {
          "opacity": 0.65,
          "width": 2,
          "line-style": "dotted",
          "line-color": graphColour("drift-removed", "#ef4444"),
          "target-arrow-color": graphColour("drift-removed", "#ef4444"),
        },
      },
      // Visual Drift outer halos placed AFTER health rings so both remain visible
      {
        selector: "node.drift-added",
        style: {
          "outline-width": 4,
          "outline-offset": 3,
          "outline-style": "solid",
          "outline-color": graphColour("drift-added", "#10b981"),
        },
      },
      {
        selector: "node.drift-modified",
        style: {
          "outline-width": 4,
          "outline-offset": 3,
          "outline-style": "dashed",
          "outline-color": graphColour("drift-modified", "#f59e0b"),
        },
      },
      {
        selector: "node.drift-removed",
        style: {
          "opacity": 0.6,
          "border-width": 3,
          "border-style": "dashed",
          "border-color": graphColour("drift-removed", "#ef4444"),
        },
      },
      {
        selector: "node.search-hit",
        style: {
          "outline-width": 5,
          "outline-offset": 3,
          "outline-style": "solid",
          "outline-color": graphColour("search-hit", "#7c3aed"),
        },
      },
    ];
  }

  // Layout option payload for each supported algorithm. cose-bilkent
  // and dagre carry algorithm-specific knobs the defaults pick poorly
  // for the typical inventory shape (sparse graph, ~50-500 nodes).
  //
  // ``preserveViewport`` -- when ``true`` the layout is configured to
  // keep the operator's current pan/zoom and reuse existing node
  // positions. Used on the 30s polling refresh path (G10.5-T3 #882):
  //   * ``fit: false`` -- cose-bilkent defaults to ``fit: true``,
  //     which would re-center+zoom-to-fit asynchronously after the
  //     layout settles and override any synchronous ``cy.pan/zoom``
  //     restore the caller does. ``fit: false`` keeps the viewport.
  //   * ``randomize: false`` -- re-randomising positions on every
  //     poll tick breaks the "refresh data, keep view" contract
  //     regardless of pan/zoom restore; deterministic positions
  //     preserve the operator's mental map across refreshes.
  // dagre / circle are deterministic and grid-shaped respectively, so
  // ``fit: false`` is the only knob that matters there.
  function layoutOptions(name, preserveViewport) {
    if (name === "cose-bilkent") {
      return {
        name: "cose-bilkent",
        // Wider spacing so the graph reads as distinct nodes rather than a
        // tangled clump: more inter-node repulsion + longer ideal edges push
        // neighbours apart and reduce edge crossings.
        nodeRepulsion: 8000,
        idealEdgeLength: 120,
        edgeElasticity: 0.45,
        nestingFactor: 0.1,
        gravity: 0.25,
        numIter: 2500,
        animate: false,
        fit: !preserveViewport,
        randomize: !preserveViewport,
      };
    }
    if (name === "dagre") {
      return {
        name: "dagre",
        rankDir: "TB",
        nodeSep: 40,
        rankSep: 60,
        animate: false,
        fit: !preserveViewport,
      };
    }
    // circle is built-in; defaults are sane.
    return { name: "circle", animate: false, fit: !preserveViewport };
  }

  // Push the selected node id back into the page URL so a copy/paste
  // reproduces the view. ``history.replaceState`` (NOT pushState) so a
  // back-button does not need to reverse through every tap.
  function updateSelectedInUrl(nodeId) {
    const url = new URL(window.location.href);
    if (nodeId) {
      url.searchParams.set("selected", nodeId);
    } else {
      url.searchParams.delete("selected");
    }
    window.history.replaceState({}, "", url.toString());
  }

  // Sync the "Show in table" header link's ``?selected=`` so a click
  // from the header takes the operator to the matching row.
  function updateTableLink(nodeId) {
    const link = document.querySelector('a[href^="/ui/topology?view=table"]');
    if (!link) {
      return;
    }
    const href = new URL(link.href, window.location.origin);
    if (nodeId) {
      href.searchParams.set("selected", nodeId);
    } else {
      href.searchParams.delete("selected");
    }
    link.href = href.pathname + href.search;
  }

  function openDrawerForNode(nodeId) {
    if (!nodeId || typeof window.htmx === "undefined") {
      return;
    }
    window.htmx.ajax("GET", "/ui/topology/node/" + encodeURIComponent(nodeId), {
      target: "#node-drawer",
      swap: "outerHTML",
    });
  }

  // Style extensions for overlays (G10.5-T3 #882). Path overlay
  // edges with the ``highlight`` class render in red/thick; path
  // overlay nodes with the ``highlight`` class get a bold red border
  // so the path itself is visually picked out from the rest of the
  // subgraph; the ``root`` node class (on dependents/dependencies
  // subgraphs) renders with a thicker border so the anchor is
  // obvious.
  function buildOverlayStyle() {
    return [
      {
        selector: "edge.highlight",
        style: {
          "width": 3,
          "line-color": graphColour("highlight", "#dc2626"),
          "target-arrow-color": graphColour("highlight", "#dc2626"),
        },
      },
      {
        // Path-node highlight (matches the path edges' colour; bolder
        // border + outline keeps the node visible against the per-
        // kind background fill). Without this rule the ``highlight``
        // class added by ``highlightPathNodes`` would be a visual
        // no-op.
        selector: "node.highlight",
        style: {
          "border-width": 4,
          "border-color": graphColour("highlight", "#dc2626"),
          "border-opacity": 1,
        },
      },
      {
        selector: "node.root",
        style: {
          "border-width": 3,
          "border-color": graphColour("highlight", "#dc2626"),
        },
      },
    ];
  }

  // Apply the path-node highlight on the active path nodes -- the
  // server emits the path node id list as a separate data island so
  // the JS can paint them after the elements island re-renders
  // (a path subgraph emits *only* the path's nodes + edges, so this
  // is a small bookkeeping step rather than a filter).
  function highlightPathNodes(cy, pathNodeIds) {
    if (!Array.isArray(pathNodeIds) || pathNodeIds.length === 0) {
      return;
    }
    cy.elements("node").removeClass("highlight");
    for (const id of pathNodeIds) {
      const node = cy.getElementById(id);
      if (node && node.length > 0) {
        node.addClass("highlight");
      }
    }
  }

  function init() {
    const container = document.getElementById("cy");
    if (!container || typeof window.cytoscape !== "function") {
      return;
    }

    // Register the layout extensions exactly once. ``cytoscape.use``
    // is idempotent on the official API, but guarding against a
    // re-init (e.g. browser back-forward cache restore) keeps the
    // console clean.
    if (window.cytoscapeCoseBilkent && !window.__mehoCoseBilkentRegistered) {
      window.cytoscape.use(window.cytoscapeCoseBilkent);
      window.__mehoCoseBilkentRegistered = true;
    }
    if (window.cytoscapeDagre && !window.__mehoDagreRegistered) {
      window.cytoscape.use(window.cytoscapeDagre);
      window.__mehoDagreRegistered = true;
    }

    const elements = readJsonIsland("topology-graph-data") || [];
    const selectedRaw = readJsonIsland("topology-graph-selected");
    const selectedId = typeof selectedRaw === "string" && selectedRaw.length > 0 ? selectedRaw : null;
    const pathNodeIds = readJsonIsland("topology-graph-path-nodes") || [];

    // Construct WITHOUT the ``layout`` option so no layout runs during
    // ``cytoscape({...})``. The initial layout is run explicitly below,
    // AFTER the ``?selected`` cross-link ``layoutstop`` listener is
    // attached. A constructor-supplied ``layout`` with ``animate:false``
    // completes synchronously inside the constructor call (cose-bilkent
    // repositions nodes via cytoscape's non-animated ``layoutPositions``,
    // which emits ``layoutstop`` in the same tick), so any listener
    // attached on the returned instance would miss it -- the cross-link
    // handler never fired (#142).
    const cy = window.cytoscape({
      container: container,
      elements: elements,
      style: buildStyle().concat(buildOverlayStyle()),
      wheelSensitivity: WHEEL_SENSITIVITY,
      minZoom: 0.1,
      maxZoom: 4,
    });

    highlightPathNodes(cy, pathNodeIds);

    // The theme can change while the page is open in two ways: the
    // computer's light or dark setting changes (the console follows it by
    // default), or the person picks Light, Dark or Same as my computer in
    // the top bar's user menu, which sets data-theme on <html>.
    // Either way the CSS variables change at once, but the canvas does not
    // repaint by itself, so rebuild the style.
    function restyle() {
      cy.style(buildStyle().concat(buildOverlayStyle()));
    }
    if (window.matchMedia) {
      window.matchMedia("(prefers-color-scheme: dark)").addEventListener("change", restyle);
    }
    if (window.MutationObserver) {
      new MutationObserver(restyle).observe(document.documentElement, {
        attributes: true,
        attributeFilter: ["data-theme"],
      });
    }

    // Expose for debugging / E2E harness
    Object.defineProperty(window, "__mehoCy", { value: cy, configurable: true });

    const blastBtn = document.getElementById("topology-blast-btn");
    const neighborhoodBtn = document.getElementById("topology-neighborhood-btn");
    const hopDepthSelect = document.getElementById("topology-hop-depth");
    const resetBtn = document.getElementById("topology-reset-btn");
    const fitBtn = document.getElementById("topology-fit-btn");
    const collapseBtn = document.getElementById("topology-collapse-btn");
    const exportPngBtn = document.getElementById("topology-export-png-btn");
    const quickFindInput = document.getElementById("topology-quick-find");
    const lodBanner = document.getElementById("topology-lod-banner");
    const lodMessage = document.getElementById("topology-lod-message");
    const lodExpandAllBtn = document.getElementById("topology-lod-expand-all");
    const impactStatus = document.getElementById("topology-impact-status");
    const sensorsToggle = document.getElementById("topology-sensors-toggle");
    const groupToggle = document.getElementById("topology-group-toggle");
    const lensBar = document.getElementById("topology-lens-bar");
    const layoutSelect = document.getElementById("topology-graph-layout");
    const dataWrapper = document.getElementById("topology-graph-data-wrapper");
    const LARGE_ESTATE_THRESHOLD = 60;
    let currentSelectedId = selectedId;

    // Master elements copy so target collapse/expand can reconstruct subgraphs cleanly
    let rawElements = elements.slice();
    const collapsedTargets = new Set();

    function syncSelectionButtons(enabled) {
      if (blastBtn) blastBtn.disabled = !enabled;
      if (neighborhoodBtn) neighborhoodBtn.disabled = !enabled;
    }

    function computeGroupStatsFromRaw() {
      const groups = new Map();
      rawElements.forEach(function (el) {
        if (el.group !== "nodes" || !el.data) return;
        const g = el.data.group_label;
        if (!g) return;
        if (!groups.has(g)) {
          groups.set(g, {
            label: g,
            nodeIds: new Set(),
            liveCount: 0,
            removedCount: 0,
            critical: 0,
            warning: 0,
            healthy: 0,
            driftCount: 0,
          });
        }
        const entry = groups.get(g);
        entry.nodeIds.add(el.data.id);
        if (el.data.drift === "removed") entry.removedCount += 1;
        else entry.liveCount += 1;
        const eff = el.data.effective_health;
        if (eff === "critical") entry.critical += 1;
        else if (eff === "warning") entry.warning += 1;
        else if (eff === "ok") entry.healthy += 1;
        if (el.data.drift) entry.driftCount += 1;
      });
      return groups;
    }

    function pruneCollapsedTargets(groups) {
      const stats = groups || computeGroupStatsFromRaw();
      Array.from(collapsedTargets).forEach(function (label) {
        const info = stats.get(label);
        if (!info || info.nodeIds.size < 2) {
          collapsedTargets.delete(label);
        }
      });
      return stats;
    }

    function countMultiNodeGroups() {
      const counts = new Map();
      cy.nodes().not(".group-container, .collapsed-group").forEach(function (n) {
        const g = n.data("group_label");
        if (g) counts.set(g, (counts.get(g) || 0) + 1);
      });
      let multi = 0;
      counts.forEach(function (cnt) {
        if (cnt >= 2) multi += 1;
      });
      return { counts: counts, multi: multi };
    }

    function updateCollapseChrome() {
      const groups = pruneCollapsedTargets();
      let multiTargets = 0;
      groups.forEach(function (info) {
        if (info.nodeIds.size >= 2) multiTargets += 1;
      });
      if (collapseBtn) {
        if (multiTargets >= 2) {
          collapseBtn.classList.remove("hidden");
          collapseBtn.textContent =
            collapsedTargets.size > 0 ? "Expand targets" : "Collapse targets";
        } else {
          collapseBtn.classList.add("hidden");
        }
      }
      if (lodBanner && lodMessage) {
        if (collapsedTargets.size > 0) {
          const liveNodeCount = rawElements.filter(function (e) {
            return e.group === "nodes" && (!e.data || e.data.drift !== "removed");
          }).length;
          lodMessage.textContent =
            "Collapsed overview: " +
            collapsedTargets.size +
            " of " +
            multiTargets +
            " targets collapsed (" +
            liveNodeCount +
            " live assets). Click any target card to expand it.";
          lodBanner.classList.remove("hidden");
        } else {
          lodBanner.classList.add("hidden");
        }
      }
    }

    function rebuildCanvasForCollapsedState(runLayout) {
      const groups = pruneCollapsedTargets();
      const hiddenNodeToSuper = new Map();
      const nextElements = [];

      // 1. Add super-nodes for each collapsed target
      collapsedTargets.forEach(function (label) {
        const info = groups.get(label);
        if (!info || info.nodeIds.size < 2) return;
        const superId = "collapsed:" + label;
        info.nodeIds.forEach(function (nid) {
          hiddenNodeToSuper.set(nid, superId);
        });
        const classes = ["collapsed-group"];
        let worstHealth = "none";
        if (info.critical > 0) {
          worstHealth = "critical";
          classes.push("health-critical");
        } else if (info.warning > 0) {
          worstHealth = "warning";
          classes.push("health-warning");
        } else if (info.healthy > 0) {
          worstHealth = "ok";
          classes.push("health-ok", "has-sensors");
        }
        if (info.driftCount > 0) {
          classes.push("drift-modified");
        }
        let suffix =
          " (" + info.liveCount + (info.liveCount === 1 ? " asset" : " assets");
        if (info.critical > 0) suffix += " · " + info.critical + " crit";
        else if (info.warning > 0) suffix += " · " + info.warning + " warn";
        if (info.removedCount > 0) suffix += " · -" + info.removedCount + " removed";
        const nonRemovedDrift = info.driftCount - info.removedCount;
        if (nonRemovedDrift > 0) suffix += " · " + nonRemovedDrift + " Δ";
        suffix += ")";
        nextElements.push({
          group: "nodes",
          data: {
            id: superId,
            name: label,
            display_label: label + suffix,
            kind: "collapsed-group",
            collapsed_target: label,
            child_count: info.liveCount,
            removed_count: info.removedCount,
            effective_health: worstHealth,
            drift: info.driftCount > 0 ? "modified" : "",
          },
          classes: classes.join(" "),
        });
      });

      // 2. Add visible (non-collapsed) nodes
      rawElements.forEach(function (el) {
        if (el.group !== "nodes" || !el.data) return;
        if (!hiddenNodeToSuper.has(el.data.id)) {
          nextElements.push(el);
        }
      });

      // 3. Add visible edges + deduplicated summary edges for collapsed endpoints
      const summaryEdges = new Map();
      rawElements.forEach(function (el) {
        if (el.group !== "edges" || !el.data) return;
        const mappedSrc = hiddenNodeToSuper.get(el.data.source) || el.data.source;
        const mappedTgt = hiddenNodeToSuper.get(el.data.target) || el.data.target;
        if (mappedSrc === mappedTgt) return; // intra-target edge hidden inside collapsed super-node
        if (mappedSrc === el.data.source && mappedTgt === el.data.target) {
          nextElements.push(el);
          return;
        }
        const pairKey = mappedSrc + "->" + mappedTgt;
        if (!summaryEdges.has(pairKey)) {
          summaryEdges.set(pairKey, {
            source: mappedSrc,
            target: mappedTgt,
            liveCount: 0,
            removedCount: 0,
            stitched: false,
            drift: "",
          });
        }
        const agg = summaryEdges.get(pairKey);
        if (el.data.drift === "removed") agg.removedCount += 1;
        else agg.liveCount += 1;
        if (el.data.stitched) agg.stitched = true;
        if (el.data.drift && (!agg.drift || el.data.drift === "added")) {
          agg.drift = el.data.drift;
        }
      });

      summaryEdges.forEach(function (agg, pairKey) {
        const classes = ["summary-edge"];
        if (agg.stitched) classes.push("stitched");
        if (agg.drift) classes.push("drift-" + agg.drift);
        const labelParts = [];
        if (agg.liveCount > 0) {
          labelParts.push(agg.liveCount + (agg.liveCount === 1 ? " link" : " links"));
        }
        if (agg.removedCount > 0) {
          labelParts.push("-" + agg.removedCount + " removed");
        }
        if (agg.stitched) {
          labelParts.push("stitch");
        }
        nextElements.push({
          group: "edges",
          data: {
            id: "sumedge:" + pairKey,
            source: agg.source,
            target: agg.target,
            kind: agg.stitched ? "stitched" : "links",
            stitched: agg.stitched,
            drift: agg.drift,
            summary_label: labelParts.join(" · "),
          },
          classes: classes.join(" "),
        });
      });

      cy.batch(function () {
        cy.elements().remove();
        cy.add(nextElements);
      });
      if (groupToggle && groupToggle.checked) {
        applyTargetGrouping(true, false);
      }
      if (sensorsToggle && !sensorsToggle.checked) {
        cy.nodes().not(".group-container, .collapsed-group").addClass("sensors-off");
      }
      updateCollapseChrome();
      if (runLayout) {
        const mode = layoutSelect ? layoutSelect.value : "cose-bilkent";
        cy.layout(layoutOptions(mode, false)).run();
      }
    }

    function applyTargetGrouping(enabled, runLayout) {
      cy.batch(function () {
        if (!enabled) {
          cy.nodes().not(".group-container, .collapsed-group").forEach(function (n) {
            if (n.parent().length > 0) n.move({ parent: null });
          });
          cy.nodes(".group-container").remove();
          return;
        }
        const info = countMultiNodeGroups();
        info.counts.forEach(function (cnt, label) {
          if (cnt < 2) return;
          const gid = "grp:" + label;
          if (cy.getElementById(gid).length === 0) {
            cy.add({
              group: "nodes",
              data: { id: gid, name: label, kind: "group-container" },
              classes: "group-container",
              selectable: false,
            });
          }
        });
        cy.nodes().not(".group-container, .collapsed-group").forEach(function (n) {
          const g = n.data("group_label");
          if (g && (info.counts.get(g) || 0) >= 2) {
            n.move({ parent: "grp:" + g });
          }
        });
      });
      if (runLayout) {
        const mode = layoutSelect ? layoutSelect.value : "cose-bilkent";
        cy.layout(layoutOptions(mode, false)).run();
      }
    }

    function renderGhostDrawer(node) {
      const drawer = document.getElementById("node-drawer");
      if (!drawer) return;
      drawer.textContent = "";
      const body = document.createElement("div");
      body.className = "card-body space-y-2 text-sm";
      const heading = document.createElement("h3");
      heading.className = "font-semibold flex items-center gap-2";
      heading.textContent = node.data("name") || node.id();
      const badgeEl = document.createElement("span");
      badgeEl.className = "badge badge-error badge-xs";
      badgeEl.textContent = "removed";
      heading.appendChild(badgeEl);
      body.appendChild(heading);

      const meta = document.createElement("p");
      meta.className = "text-xs text-muted";
      meta.textContent =
        "Kind: " +
        (node.data("kind") || "unknown") +
        (node.data("group_label") ? " · Target: " + node.data("group_label") : "");
      body.appendChild(meta);

      const detail = document.createElement("p");
      detail.className = "text-xs text-muted";
      detail.textContent =
        "This asset was removed during the active drift window" +
        (node.data("removed_at") ? " (" + node.data("removed_at") + ")." : ".");
      body.appendChild(detail);
      drawer.appendChild(body);
    }

    let activeLens = "all";
    let activeImpactRootId = null;
    let activeNeighborhoodRootId = null;
    let activeNeighborhoodHops = 2;

    function clearFocusClasses() {
      activeImpactRootId = null;
      activeNeighborhoodRootId = null;
      cy.elements().removeClass("dimmed impact-downstream impact-upstream impact-edge search-hit");
      if (resetBtn) resetBtn.classList.add("hidden");
      if (impactStatus) {
        impactStatus.classList.add("hidden");
        impactStatus.textContent = "";
      }
    }

    function highlightNeighborhood(rootId, maxHops, skipFit) {
      const targetId = rootId || currentSelectedId;
      if (!targetId) return;
      const root = cy.getElementById(targetId);
      if (!root || root.length === 0) return;
      clearFocusClasses();

      const normalizedHops = typeof maxHops === "number" && !isNaN(maxHops) ? maxHops : 2;
      const depthCap = normalizedHops > 0 ? normalizedHops : 99;
      const keepNodes = new Set([targetId]);
      const keepEdges = new Set();
      let frontier = [targetId];
      for (let hop = 1; hop <= depthCap && frontier.length > 0; hop += 1) {
        const nextFrontier = [];
        frontier.forEach(function (cur) {
          const curNode = cy.getElementById(cur);
          curNode.connectedEdges().forEach(function (edge) {
            const other = edge.data("source") === cur ? edge.data("target") : edge.data("source");
            keepEdges.add(edge.id());
            if (!keepNodes.has(other)) {
              keepNodes.add(other);
              nextFrontier.push(other);
            }
          });
        });
        frontier = nextFrontier;
      }

      cy.batch(function () {
        cy.nodes().not(".group-container").forEach(function (n) {
          if (!keepNodes.has(n.id())) n.addClass("dimmed");
        });
        cy.nodes(".group-container").forEach(function (grp) {
          const hasVisibleChild = grp.children().some(function (ch) {
            return keepNodes.has(ch.id());
          });
          if (!hasVisibleChild) grp.addClass("dimmed");
        });
        cy.edges().forEach(function (e) {
          if (keepEdges.has(e.id())) e.addClass("impact-edge");
          else e.addClass("dimmed");
        });
      });

      root.select();
      activeNeighborhoodRootId = root.id();
      activeNeighborhoodHops = normalizedHops;
      if (!skipFit) {
        cy.fit(cy.elements().not(".dimmed"), 40);
      }
      if (resetBtn) resetBtn.classList.remove("hidden");
      if (impactStatus) {
        const hopText = normalizedHops > 0 ? normalizedHops + "-hop" : "all-hop";
        impactStatus.textContent =
          hopText + " neighborhood: " + Math.max(0, keepNodes.size - 1) + " neighbors";
        impactStatus.classList.remove("hidden");
      }
    }

    // Client-side cross-layer affected-systems highlight (walks same-as bidirectionally,
    // skipping superseded edges so UI matches topology/explore.py).
    function highlightImpact(rootId) {
      const targetId = rootId || currentSelectedId;
      if (!targetId) return;
      const root = cy.getElementById(targetId);
      if (!root || root.length === 0) return;
      clearFocusClasses();

      const downstream = new Set();
      const upstream = new Set();
      const hitEdges = new Set();

      // Downstream dependents: incoming edges (from -> to == current) + bidirectional same-as
      const downQueue = [targetId];
      const downSeen = new Set([targetId]);
      while (downQueue.length > 0) {
        const cur = downQueue.shift();
        const curNode = cy.getElementById(cur);
        curNode.connectedEdges().forEach(function (edge) {
          if (edge.data("superseded")) return;
          const kind = edge.data("kind");
          const src = edge.data("source");
          const tgt = edge.data("target");
          let next = null;
          if (tgt === cur) {
            next = src;
          } else if (kind === "same-as" && src === cur) {
            next = tgt;
          }
          if (next && !downSeen.has(next)) {
            downSeen.add(next);
            downstream.add(next);
            hitEdges.add(edge.id());
            downQueue.push(next);
          }
        });
      }

      // Upstream dependencies: outgoing edges (source == current -> target) + bidirectional same-as
      const upQueue = [targetId];
      const upSeen = new Set([targetId]);
      while (upQueue.length > 0) {
        const cur = upQueue.shift();
        const curNode = cy.getElementById(cur);
        curNode.connectedEdges().forEach(function (edge) {
          if (edge.data("superseded")) return;
          const kind = edge.data("kind");
          const src = edge.data("source");
          const tgt = edge.data("target");
          let next = null;
          if (src === cur) {
            next = tgt;
          } else if (kind === "same-as" && tgt === cur) {
            next = src;
          }
          if (next && !upSeen.has(next)) {
            upSeen.add(next);
            upstream.add(next);
            hitEdges.add(edge.id());
            upQueue.push(next);
          }
        });
      }

      const keepNodes = new Set([targetId, ...downstream, ...upstream]);
      cy.batch(function () {
        cy.nodes().not(".group-container").forEach(function (n) {
          const nid = n.id();
          if (!keepNodes.has(nid)) {
            n.addClass("dimmed");
          } else if (downstream.has(nid)) {
            n.addClass("impact-downstream");
          } else if (upstream.has(nid)) {
            n.addClass("impact-upstream");
          }
        });
        cy.nodes(".group-container").forEach(function (grp) {
          const hasVisibleChild = grp.children().some(function (ch) {
            return keepNodes.has(ch.id());
          });
          if (!hasVisibleChild) grp.addClass("dimmed");
        });
        cy.edges().forEach(function (e) {
          if (hitEdges.has(e.id())) {
            e.addClass("impact-edge");
          } else {
            e.addClass("dimmed");
          }
        });
      });

      root.select();
      activeImpactRootId = root.id();
      if (resetBtn) resetBtn.classList.remove("hidden");
      if (impactStatus) {
        impactStatus.textContent =
          "Affected: " + downstream.size + " downstream · " + upstream.size + " upstream";
        impactStatus.classList.remove("hidden");
      }
    }

    function applyLens(lens) {
      activeLens = lens || "all";
      clearFocusClasses();
      if (activeLens === "all") {
        cy.fit(undefined, 30);
        return;
      }
      const keepNodes = new Set();
      const keepEdges = new Set();
      if (lens === "unhealthy") {
        cy.nodes().forEach(function (n) {
          const eff = n.data("effective_health");
          if (eff === "critical" || eff === "warning") keepNodes.add(n.id());
        });
      } else if (lens === "compute") {
        const okKinds = new Set([
          "target", "collapsed-group", "node", "cluster", "datacenter", "workload-domain",
          "baremetal", "server", "host", "vm", "datastore", "appliance",
        ]);
        cy.nodes().forEach(function (n) {
          if (okKinds.has(n.data("kind"))) keepNodes.add(n.id());
        });
      } else if (lens === "network") {
        const okKinds = new Set([
          "target", "collapsed-group", "network", "gateway", "segment", "virtual-service",
          "pool", "pool-member", "load-balancer", "vip", "host", "vm",
          "dns-record", "ingress", "service",
        ]);
        cy.nodes().forEach(function (n) {
          if (okKinds.has(n.data("kind"))) keepNodes.add(n.id());
        });
      } else if (lens === "stitched") {
        cy.edges().forEach(function (e) {
          if (e.data("stitched")) {
            keepEdges.add(e.id());
            keepNodes.add(e.data("source"));
            keepNodes.add(e.data("target"));
          }
        });
      } else if (lens === "drift") {
        cy.nodes().not(".group-container").forEach(function (n) {
          if (n.data("drift")) keepNodes.add(n.id());
        });
        cy.edges().forEach(function (e) {
          if (e.data("drift")) {
            keepEdges.add(e.id());
            keepNodes.add(e.data("source"));
            keepNodes.add(e.data("target"));
          }
        });
      }
      cy.batch(function () {
        cy.nodes().not(".group-container").forEach(function (n) {
          if (!keepNodes.has(n.id())) n.addClass("dimmed");
        });
        cy.nodes(".group-container").forEach(function (grp) {
          const hasVisibleChild = grp.children().some(function (ch) {
            return keepNodes.has(ch.id());
          });
          if (!hasVisibleChild) grp.addClass("dimmed");
        });
        cy.edges().forEach(function (e) {
          const keep =
            keepEdges.size > 0
              ? keepEdges.has(e.id())
              : keepNodes.has(e.data("source")) && keepNodes.has(e.data("target"));
          if (!keep) e.addClass("dimmed");
        });
      });
      if (resetBtn) resetBtn.classList.remove("hidden");
    }

    if (lensBar) {
      lensBar.querySelectorAll("button[data-topo-lens]").forEach(function (btn) {
        btn.addEventListener("click", function () {
          const lens = btn.getAttribute("data-topo-lens") || "all";
          lensBar.querySelectorAll("button[data-topo-lens]").forEach(function (other) {
            const active = other === btn;
            other.classList.toggle("btn-primary", active);
            other.classList.toggle("btn-ghost", !active);
            other.setAttribute("aria-pressed", active ? "true" : "false");
          });
          applyLens(lens);
        });
      });
    }

    if (blastBtn) {
      blastBtn.addEventListener("click", function () {
        if (currentSelectedId) highlightImpact(currentSelectedId);
      });
    }
    if (neighborhoodBtn) {
      neighborhoodBtn.addEventListener("click", function () {
        const hops = hopDepthSelect ? parseInt(hopDepthSelect.value, 10) : 2;
        if (currentSelectedId) highlightNeighborhood(currentSelectedId, isNaN(hops) ? 2 : hops);
      });
    }
    if (resetBtn) {
      resetBtn.addEventListener("click", function () {
        activeLens = "all";
        clearFocusClasses();
        if (quickFindInput) quickFindInput.value = "";
        if (lensBar) {
          lensBar.querySelectorAll("button[data-topo-lens]").forEach(function (other) {
            const isAll = other.getAttribute("data-topo-lens") === "all";
            other.classList.toggle("btn-primary", isAll);
            other.classList.toggle("btn-ghost", !isAll);
            other.setAttribute("aria-pressed", isAll ? "true" : "false");
          });
        }
      });
    }
    function reapplyActiveLensIfNeeded() {
      if (activeLens && activeLens !== "all") {
        applyLens(activeLens);
      }
    }

    function matchesQuickFind(name, kind, groupLabel, term) {
      const hay = (
        (name || "") +
        " " +
        (kind || "") +
        " " +
        (groupLabel || "")
      ).toLowerCase();
      return hay.indexOf(term) !== -1;
    }

    if (collapseBtn) {
      collapseBtn.addEventListener("click", function () {
        if (collapsedTargets.size > 0) {
          collapsedTargets.clear();
        } else {
          computeGroupStatsFromRaw().forEach(function (info, label) {
            if (info.nodeIds.size >= 2) collapsedTargets.add(label);
          });
        }
        rebuildCanvasForCollapsedState(true);
        reapplyActiveLensIfNeeded();
      });
    }
    if (lodExpandAllBtn) {
      lodExpandAllBtn.addEventListener("click", function () {
        collapsedTargets.clear();
        rebuildCanvasForCollapsedState(true);
        reapplyActiveLensIfNeeded();
      });
    }
    if (fitBtn) {
      fitBtn.addEventListener("click", function () {
        cy.fit(undefined, 30);
      });
    }
    if (exportPngBtn) {
      exportPngBtn.addEventListener("click", function () {
        const bg =
          getComputedStyle(document.documentElement)
            .getPropertyValue("--color-base-100")
            .trim() || graphColour("label-bg", "#f8fafc");
        const dataUrl = cy.png({ full: true, scale: 2, bg: bg });
        const link = document.createElement("a");
        link.href = dataUrl;
        link.download = "meho-topology-" + new Date().toISOString().slice(0, 19).replace(/[:T]/g, "-") + ".png";
        document.body.appendChild(link);
        link.click();
        document.body.removeChild(link);
      });
    }
    if (quickFindInput) {
      quickFindInput.addEventListener("input", function () {
        const term = quickFindInput.value.trim().toLowerCase();
        cy.nodes().removeClass("search-hit");
        if (!term) return;
        cy.nodes().not(".group-container").forEach(function (n) {
          if (matchesQuickFind(n.data("name"), n.data("kind"), n.data("group_label"), term)) {
            n.addClass("search-hit");
          }
        });
      });
      quickFindInput.addEventListener("keydown", function (event) {
        if (event.key !== "Enter") return;
        event.preventDefault();
        const term = quickFindInput.value.trim().toLowerCase();
        if (!term) return;
        // If the match lives inside a collapsed target, expand that target automatically!
        const matchRaw = rawElements.find(function (el) {
          if (el.group !== "nodes" || !el.data) return false;
          return matchesQuickFind(el.data.name, el.data.kind, el.data.group_label, term);
        });
        if (matchRaw && matchRaw.data && matchRaw.data.group_label && collapsedTargets.has(matchRaw.data.group_label)) {
          collapsedTargets.delete(matchRaw.data.group_label);
          rebuildCanvasForCollapsedState(true);
          reapplyActiveLensIfNeeded();
        }
        const hit = matchRaw ? cy.getElementById(matchRaw.data.id) : cy.nodes(".search-hit").first();
        if (hit && hit.length > 0) {
          hit.addClass("search-hit");
          cy.elements("node:selected").unselect();
          hit.select();
          currentSelectedId = hit.id();
          syncSelectionButtons(true);
          cy.animate({ center: { eles: hit }, zoom: Math.max(cy.zoom(), 1.1) }, { duration: 180 });
          if (hit.data("drift") === "removed") {
            renderGhostDrawer(hit);
            updateSelectedInUrl(null);
            updateTableLink(null);
          } else {
            openDrawerForNode(hit.id());
            updateSelectedInUrl(hit.id());
            updateTableLink(hit.id());
          }
        }
      });
    }
    if (sensorsToggle) {
      sensorsToggle.addEventListener("change", function () {
        const show = sensorsToggle.checked;
        cy.nodes().not(".group-container, .collapsed-group").toggleClass("sensors-off", !show);
      });
    }
    if (groupToggle) {
      groupToggle.addEventListener("change", function () {
        applyTargetGrouping(groupToggle.checked, true);
      });
    }

    // Node-tap -> expand collapsed target, show ghost drawer, or swap live drawer.
    cy.on("tap", "node", function (event) {
      const node = event.target;
      if (node.hasClass("group-container")) return;
      if (node.hasClass("collapsed-group")) {
        const label = node.data("collapsed_target");
        if (label) {
          collapsedTargets.delete(label);
          rebuildCanvasForCollapsedState(true);
          reapplyActiveLensIfNeeded();
        }
        return;
      }
      const nodeId = node.id();
      currentSelectedId = nodeId;
      syncSelectionButtons(true);
      cy.elements("node:selected").unselect();
      node.select();
      if (node.data("drift") === "removed") {
        renderGhostDrawer(node);
        updateSelectedInUrl(null);
        updateTableLink(null);
        return;
      }
      openDrawerForNode(nodeId);
      updateSelectedInUrl(nodeId);
      updateTableLink(nodeId);
    });

    // Double-click an expanded target container box to collapse it back into a super-node.
    cy.on("dbltap", "node.group-container", function (event) {
      const label = event.target.data("name");
      if (!label) return;
      collapsedTargets.add(label);
      rebuildCanvasForCollapsedState(true);
      reapplyActiveLensIfNeeded();
    });

    // Background tap clears the selection.
    cy.on("tap", function (event) {
      if (event.target === cy) {
        currentSelectedId = null;
        syncSelectionButtons(false);
        cy.elements("node:selected").unselect();
        updateSelectedInUrl(null);
        updateTableLink(null);
      }
    });

    // Layout switcher. A deliberate user-driven layout change should
    // re-fit + re-randomize -- the operator explicitly asked for a
    // new arrangement, so the cose-bilkent / dagre / circle default
    // shape is the desired outcome.
    if (layoutSelect) {
      layoutSelect.addEventListener("change", function () {
        cy.layout(layoutOptions(layoutSelect.value, false)).run();
      });
    }

    // Auto-enable target grouping when multiple targets share the canvas
    // (e.g. outer lab + inner VCF + NSX) so cross-layer stitched seams stand out.
    const rawNodeCount = rawElements.filter(function (e) {
      return e.group === "nodes";
    }).length;
    const initialDrift = dataWrapper ? dataWrapper.getAttribute("data-drift-window") || "" : "";
    const initialOverlay = dataWrapper ? dataWrapper.getAttribute("data-overlay-mode") || "" : "";
    const groupInfoInit = countMultiNodeGroups();
    if (groupToggle && groupInfoInit.multi >= 2) {
      groupToggle.checked = true;
      if (
        rawNodeCount >= LARGE_ESTATE_THRESHOLD &&
        !selectedId &&
        !initialOverlay &&
        !initialDrift
      ) {
        // Large-estate LOD: start in collapsed target overview so 100-500+ node
        // estates load instantly as legible target cards with cross-layer links.
        computeGroupStatsFromRaw().forEach(function (info, label) {
          if (info.nodeIds.size >= 2) collapsedTargets.add(label);
        });
        rebuildCanvasForCollapsedState(false);
      } else {
        applyTargetGrouping(true, false);
        updateCollapseChrome();
      }
    } else {
      updateCollapseChrome();
    }

    if (selectedId) {
      cy.one("layoutstop", function () {
        const node = cy.getElementById(selectedId);
        if (node && node.length > 0) {
          currentSelectedId = selectedId;
          syncSelectionButtons(true);
          node.select();
          cy.center(node);
          openDrawerForNode(selectedId);
        }
      });
    }

    // Delegated handler for the drawer's "Highlight affected" button (graph view only).
    document.body.addEventListener("click", function (event) {
      const btn =
        event.target && event.target.closest
          ? event.target.closest('[data-action="highlight-impact"]')
          : null;
      if (!btn) return;
      const targetId = btn.getAttribute("data-node-id") || currentSelectedId;
      if (targetId) highlightImpact(targetId);
    });

    // Reveal the graph-only "Highlight affected" button whenever a drawer swaps in.
    document.body.addEventListener("htmx:afterSwap", function (event) {
      const target = event && event.detail ? event.detail.target : null;
      if (!target || target.id !== "node-drawer") return;
      target.querySelectorAll('[data-action="highlight-impact"]').forEach(function (el) {
        el.classList.remove("hidden");
      });
    });

    // Run the initial layout now that every init-time listener --
    // including the ``?selected`` cross-link ``layoutstop`` handler
    // above -- is attached. Same shape as the old constructor
    // ``layout`` option: fit-to-canvas + randomized starting positions
    // so cose-bilkent finds a clean arrangement for first-seen data.
    cy.layout(layoutOptions("cose-bilkent", false)).run();

    // Update live KPI bar counters and lens badges from the refreshed data island
    // using textContent only (no innerHTML).
    function readIntAttr(el, name) {
      if (!el) return 0;
      const parsed = parseInt(el.getAttribute(name) || "0", 10);
      return Number.isNaN(parsed) ? 0 : parsed;
    }

    function updateHealthSummaryFromIsland() {
      const wrapper = document.getElementById("topology-graph-data-wrapper");
      const total = readIntAttr(wrapper, "data-health-total");
      const nodeCount = wrapper ? readIntAttr(wrapper, "data-node-count") : total;
      const edgeCount = wrapper ? readIntAttr(wrapper, "data-edge-count") : 0;
      const critical = readIntAttr(wrapper, "data-health-critical");
      const warning = readIntAttr(wrapper, "data-health-warning");
      const healthy = readIntAttr(wrapper, "data-health-healthy");
      const unhealthy = readIntAttr(wrapper, "data-health-unhealthy");
      const monitored = readIntAttr(wrapper, "data-health-monitored");
      const stitched = readIntAttr(wrapper, "data-health-stitched");

      const nodeCountEl = document.getElementById("topology-node-count");
      if (nodeCountEl) nodeCountEl.textContent = String(nodeCount);
      const edgeCountEl = document.getElementById("topology-edge-count");
      if (edgeCountEl) edgeCountEl.textContent = String(edgeCount);

      const unhealthyBadge = document.getElementById("topology-unhealthy-badge");
      if (unhealthyBadge) {
        unhealthyBadge.textContent = String(unhealthy);
        unhealthyBadge.classList.toggle("hidden", unhealthy <= 0);
      }
      const stitchedBadge = document.getElementById("topology-stitched-badge");
      if (stitchedBadge) {
        stitchedBadge.textContent = String(stitched);
        stitchedBadge.classList.toggle("hidden", stitched <= 0);
      }

      const summaryGroup = document.getElementById("topology-health-summary-badges");
      if (summaryGroup) {
        summaryGroup.classList.toggle("hidden", monitored <= 0 && unhealthy <= 0);
      }
      const criticalEl = document.getElementById("topology-health-critical");
      if (criticalEl) {
        criticalEl.textContent = String(critical) + " critical";
        criticalEl.classList.toggle("hidden", critical <= 0);
      }
      const warningEl = document.getElementById("topology-health-warning");
      if (warningEl) {
        warningEl.textContent = String(warning) + " warning";
        warningEl.classList.toggle("hidden", warning <= 0);
      }
      const healthyEl = document.getElementById("topology-health-healthy");
      if (healthyEl) {
        healthyEl.textContent = String(healthy) + " healthy";
        healthyEl.classList.toggle("hidden", healthy <= 0);
      }
    }

    // ----- G10.5-T3 (#882) polling-refresh handler -----
    //
    // The data island wrapper carries
    // ``hx-trigger="every 30s"`` + ``hx-swap="outerHTML"``. When
    // HTMX swaps in the new wrapper, we re-read the elements island
    // and replace the Cytoscape graph in place, preserving the
    // operator's current pan + zoom (the layout re-run would
    // otherwise center the graph and zoom-fit, throwing the
    // operator off the node they were inspecting).
    //
    // The handler is bound on ``document.body`` so it survives the
    // wrapper element being replaced (HTMX rebuilds it on every
    // swap). The ``detail.target`` check pins it to the topology
    // graph wrapper -- other surfaces' HTMX swaps on the same page
    // are no-ops here.
    function applyRefreshedIsland() {
      const fresh = readJsonIsland("topology-graph-data");
      if (!Array.isArray(fresh)) {
        return;
      }
      rawElements = fresh.slice();
      pruneCollapsedTargets();
      const prevImpactRoot = activeImpactRootId;
      const prevNeighborhoodRoot = activeNeighborhoodRootId;
      const prevNeighborhoodHops = activeNeighborhoodHops;
      const prevLens = activeLens;
      if (collapsedTargets.size > 0) {
        rebuildCanvasForCollapsedState(false);
      } else {
        cy.batch(function () {
          cy.elements().remove();
          cy.add(fresh);
        });
        if (groupToggle && groupToggle.checked) {
          applyTargetGrouping(true, false);
        }
        if (sensorsToggle && !sensorsToggle.checked) {
          cy.nodes().not(".group-container, .collapsed-group").addClass("sensors-off");
        }
        updateCollapseChrome();
      }
      const layoutSelectEl = document.getElementById("topology-graph-layout");
      const layoutName = layoutSelectEl ? layoutSelectEl.value : "cose-bilkent";
      cy.layout(layoutOptions(layoutName, true)).run();
      // Re-apply active focus (affected-systems highlight, neighborhood, or lens) so 30s polls preserve operator view.
      if (prevImpactRoot && cy.getElementById(prevImpactRoot).length > 0) {
        highlightImpact(prevImpactRoot);
      } else if (prevNeighborhoodRoot && cy.getElementById(prevNeighborhoodRoot).length > 0) {
        highlightNeighborhood(prevNeighborhoodRoot, prevNeighborhoodHops, true);
      } else if (prevLens && prevLens !== "all") {
        applyLens(prevLens);
      } else {
        clearFocusClasses();
      }
      // Re-apply the path highlight if the new payload carries one.
      const newPathNodes = readJsonIsland("topology-graph-path-nodes") || [];
      highlightPathNodes(cy, newPathNodes);
      // Refresh KPI bar counts + lens badges from the newly swapped island.
      updateHealthSummaryFromIsland();
    }

    document.body.addEventListener("htmx:afterSwap", function (event) {
      const target = event && event.detail ? event.detail.target : null;
      if (!target || target.id !== "topology-graph-data-wrapper") {
        return;
      }
      applyRefreshedIsland();
    });
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }
})();
