// Full-screen interactive pan/zoom layered SVG UTXO Trace Graph:
// Live SSE wave progress + Cancel, opt-in visibility-aware Watch mode with diff pulse,
// Peel-Chain Collapse toggle, Cluster Color Overlay, and slide-over Node/Edge Inspector.

import {
  clearEl,
  confidenceBadgeClass,
  downloadText,
  el,
  fmtBtcShort,
  fmtSats,
  postJson,
  shortTxid,
  showToast,
  streamTrace,
  svgEl,
  verdictMeta,
} from "./api.js";
import { formatBoltzmannShort, formatTxStatus } from "./audit.js";
import { SAMPLE_TRACE } from "./samples.js";

const CLUSTER_CLASS_COUNT = 8;

export function initTraceWorkspace({ onOpenAudit }) {
  const rail = document.getElementById("trace-rail");
  const collapseRailBtn = document.getElementById("rail-collapse-btn");
  const expandRailBtn = document.getElementById("rail-expand-btn");
  const hudTop = document.querySelector(".stage-hud-top");

  const form = document.getElementById("trace-form");
  const seedInput = document.getElementById("trace-seed");
  const dirButtons = [...document.querySelectorAll("#trace-dir-group .seg-btn")];
  const dirForwardBtn = document.getElementById("dir-forward-btn");
  const dirHint = document.getElementById("dir-hint");
  const depthInput = document.getElementById("trace-depth");
  const depthVal = document.getElementById("trace-depth-val");
  const maxNodesInput = document.getElementById("trace-max-nodes");
  const followSel = document.getElementById("trace-follow");
  const clusterSel = document.getElementById("trace-cluster");
  const minSatsInput = document.getElementById("trace-min-sats");
  const fanoutInput = document.getElementById("trace-fanout");
  const stopCjCheck = document.getElementById("trace-stop-cj");
  const bip329Input = document.getElementById("trace-bip329");
  const bundleFile = document.getElementById("trace-bundle-file");
  const bundleClearBtn = document.getElementById("trace-bundle-clear");
  const bundleStatus = document.getElementById("trace-bundle-status");

  const runBtn = document.getElementById("trace-run-btn");
  const cancelBtn = document.getElementById("trace-cancel-btn");
  const sseHud = document.getElementById("sse-hud");
  const sseText = document.getElementById("sse-text");
  const sseCancelBtn = document.getElementById("sse-cancel-btn");
  const demoBtn = document.getElementById("trace-demo-btn");
  const emptyDemoBtn = document.getElementById("empty-demo-btn");
  const emptyFocusSeed = document.getElementById("empty-focus-seed");
  const emptyOverlay = document.getElementById("trace-empty");

  const hudSummary = document.getElementById("hud-summary");
  const toggleCollapse = document.getElementById("toggle-collapse");
  const toggleClusters = document.getElementById("toggle-clusters");
  const watchControl = document.getElementById("watch-control");
  const toggleWatch = document.getElementById("toggle-watch");
  const watchIntervalSel = document.getElementById("watch-interval");
  const watchStatus = document.getElementById("watch-status");

  const canvasWrap = document.getElementById("trace-canvas-wrap");
  const svg = document.getElementById("trace-svg");
  const viewport = document.getElementById("trace-viewport");
  const zoomInBtn = document.getElementById("zoom-in");
  const zoomOutBtn = document.getElementById("zoom-out");
  const zoomFitBtn = document.getElementById("zoom-fit");

  const inspector = document.getElementById("trace-inspector");
  const inspTitle = document.getElementById("insp-title");
  const inspTxid = document.getElementById("insp-txid");
  const inspBody = document.getElementById("insp-body");
  const inspClose = document.getElementById("insp-close");
  const exportButtons = [...document.querySelectorAll("[data-trace-export]")];

  let selectedDirection = "bidirectional";
  let loadedBundle = null;
  let currentGraph = null;
  let lastRequest = null;
  let activeAbort = null;
  let selectedId = null;
  let healthSnapshot = null;

  // Pan & zoom transform state
  let transform = { x: 40, y: 40, scale: 1 };
  let contentBounds = { minX: 0, minY: 0, maxX: 600, maxY: 400 };
  let isDragging = false;
  let dragStart = { x: 0, y: 0, tx: 0, ty: 0 };

  // Watch mode state (opt-in sovereign frontier polling)
  let watchTimer = null;
  let watchCountdownTimer = null;
  let watchPulseTimer = null;
  let watchAbort = null;
  let watchNextAt = 0;
  let watchBusy = false;
  let traceGeneration = 0;
  let newlyAddedNodes = new Set();
  let newlyAddedEdges = new Set();

  // --- Controls Wiring ---
  depthInput.addEventListener("input", () => {
    depthVal.textContent = depthInput.value;
  });

  for (const btn of dirButtons) {
    btn.addEventListener("click", () => {
      if (btn.disabled) return;
      selectedDirection = btn.dataset.dir;
      for (const b of dirButtons) b.classList.toggle("active", b === btn);
    });
  }

  collapseRailBtn.addEventListener("click", () => {
    rail.classList.add("hidden");
    expandRailBtn.classList.remove("hidden");
    hudTop.classList.add("with-expand");
  });

  expandRailBtn.addEventListener("click", () => {
    rail.classList.remove("hidden");
    expandRailBtn.classList.add("hidden");
    hudTop.classList.remove("with-expand");
  });

  inspClose.addEventListener("click", () => {
    inspector.classList.add("hidden");
    selectedId = null;
    if (currentGraph) renderGraph(currentGraph, false);
  });

  bundleFile.addEventListener("change", async () => {
    const file = bundleFile.files?.[0];
    if (!file) return;
    try {
      const text = await file.text();
      const parsed = JSON.parse(text);
      if (!Array.isArray(parsed) || parsed.length === 0) {
        throw new Error("Bundle JSON must be a non-empty array of ResolvedTransaction objects");
      }
      loadedBundle = parsed;
      bundleStatus.textContent = `Loaded ${parsed.length} offline transactions (${file.name})`;
      bundleClearBtn.classList.remove("hidden");
      if (!seedInput.value.trim() && parsed[0]?.txid) {
        seedInput.value = parsed[0].txid;
      }
      updateWatchAvailability();
    } catch (err) {
      loadedBundle = null;
      bundleStatus.textContent = `Bundle error: ${err.message}`;
    }
  });

  bundleClearBtn.addEventListener("click", () => {
    loadedBundle = null;
    bundleFile.value = "";
    bundleStatus.textContent = "";
    bundleClearBtn.classList.add("hidden");
    updateWatchAvailability();
  });

  toggleCollapse.addEventListener("change", () => {
    if (currentGraph) renderGraph(currentGraph, true);
  });

  toggleClusters.addEventListener("change", () => {
    if (currentGraph) renderGraph(currentGraph, false);
  });

  // --- Pan & Zoom Interactions ---
  function applyTransform() {
    viewport.setAttribute(
      "transform",
      `translate(${transform.x.toFixed(1)}, ${transform.y.toFixed(1)}) scale(${transform.scale.toFixed(3)})`
    );
  }

  function fitToView() {
    const rect = canvasWrap.getBoundingClientRect();
    if (!rect.width || !rect.height) return;
    const padX = 72;
    const padY = 92;
    const cw = Math.max(100, contentBounds.maxX - contentBounds.minX);
    const ch = Math.max(100, contentBounds.maxY - contentBounds.minY);
    const scale = Math.min(
      1.25,
      Math.max(0.22, Math.min((rect.width - padX * 2) / cw, (rect.height - padY * 2) / ch))
    );
    transform.scale = scale;
    transform.x = (rect.width - cw * scale) / 2 - contentBounds.minX * scale;
    transform.y = (rect.height - ch * scale) / 2 - contentBounds.minY * scale;
    applyTransform();
  }

  function zoomBy(factor, cx, cy) {
    const rect = canvasWrap.getBoundingClientRect();
    const px = cx != null ? cx - rect.left : rect.width / 2;
    const py = cy != null ? cy - rect.top : rect.height / 2;
    const nextScale = Math.min(2.5, Math.max(0.2, transform.scale * factor));
    const ratio = nextScale / transform.scale;
    transform.x = px - (px - transform.x) * ratio;
    transform.y = py - (py - transform.y) * ratio;
    transform.scale = nextScale;
    applyTransform();
  }

  canvasWrap.addEventListener(
    "wheel",
    (e) => {
      if (!currentGraph) return;
      e.preventDefault();
      zoomBy(e.deltaY < 0 ? 1.12 : 0.89, e.clientX, e.clientY);
    },
    { passive: false }
  );

  canvasWrap.addEventListener("pointerdown", (e) => {
    if (e.button !== 0 || e.target.closest(".graph-node, .graph-edge")) return;
    isDragging = true;
    canvasWrap.classList.add("dragging");
    dragStart = { x: e.clientX, y: e.clientY, tx: transform.x, ty: transform.y };
  });

  window.addEventListener("pointermove", (e) => {
    if (!isDragging) return;
    transform.x = dragStart.tx + (e.clientX - dragStart.x);
    transform.y = dragStart.ty + (e.clientY - dragStart.y);
    applyTransform();
  });

  window.addEventListener("pointerup", () => {
    if (!isDragging) return;
    isDragging = false;
    canvasWrap.classList.remove("dragging");
  });

  zoomInBtn.addEventListener("click", () => zoomBy(1.2));
  zoomOutBtn.addEventListener("click", () => zoomBy(0.83));
  zoomFitBtn.addEventListener("click", fitToView);

  // --- Watch Mode (Opt-In Sovereign Frontier Polling) ---
  function canWatch() {
    if (!currentGraph || !lastRequest) return false;
    if (lastRequest.bundle) return false;
    if (healthSnapshot?.public_mode) return false;
    if (healthSnapshot?.mode !== "online") return false;
    return true;
  }

  function updateWatchAvailability() {
    const allowed = canWatch();
    toggleWatch.disabled = !allowed;
    watchIntervalSel.disabled = !allowed;
    if (!allowed && toggleWatch.checked) {
      toggleWatch.checked = false;
      stopWatch();
    }
    if (healthSnapshot?.public_mode) {
      watchControl.classList.add("hidden");
    } else {
      watchControl.classList.remove("hidden");
    }
  }

  function clearWatchTimers() {
    if (watchTimer) clearTimeout(watchTimer);
    if (watchCountdownTimer) clearInterval(watchCountdownTimer);
    watchTimer = null;
    watchCountdownTimer = null;
  }

  function abortActiveWatchPoll() {
    if (watchAbort) {
      watchAbort.abort();
      watchAbort = null;
    }
  }

  function stopWatch() {
    clearWatchTimers();
    abortActiveWatchPoll();
    watchStatus.classList.add("hidden");
    watchStatus.textContent = "";
  }

  function scheduleNextWatchTick() {
    if (!toggleWatch.checked || !canWatch()) {
      stopWatch();
      return;
    }
    if (document.visibilityState === "hidden") {
      clearWatchTimers();
      abortActiveWatchPoll();
      watchStatus.textContent = "paused (tab hidden)";
      watchStatus.classList.remove("hidden");
      return;
    }
    const secs = Math.max(10, Number(watchIntervalSel.value) || 30);
    watchNextAt = Date.now() + secs * 1000;
    watchStatus.classList.remove("hidden");
    watchStatus.textContent = `next ${secs}s`;

    clearWatchTimers();
    watchCountdownTimer = setInterval(() => {
      if (!toggleWatch.checked || document.visibilityState === "hidden") return;
      if (watchBusy) {
        watchStatus.textContent = "checking…";
      } else {
        const rem = Math.max(0, Math.ceil((watchNextAt - Date.now()) / 1000));
        watchStatus.textContent = `next ${rem}s`;
      }
    }, 1000);

    watchTimer = setTimeout(runWatchTick, secs * 1000);
  }

  async function runWatchTick() {
    if (!toggleWatch.checked || !canWatch() || document.visibilityState === "hidden") return;
    if (watchBusy || activeAbort) {
      scheduleNextWatchTick();
      return;
    }
    const gen = traceGeneration;
    const reqSnapshot = lastRequest;
    const controller = new AbortController();
    watchAbort = controller;
    watchBusy = true;
    watchStatus.textContent = "checking…";
    try {
      const fresh = await postJson(
        "/api/v1/trace",
        {
          ...reqSnapshot,
          collapsed: false,
          format: "json",
        },
        { signal: controller.signal }
      );
      if (gen !== traceGeneration || !toggleWatch.checked) return;
      applyWatchDiff(currentGraph, fresh);
    } catch (err) {
      if (err.name !== "AbortError" && gen === traceGeneration && toggleWatch.checked) {
        showToast(`Watch check failed: ${err.message}`, "err");
      }
    } finally {
      if (watchAbort === controller) watchAbort = null;
      watchBusy = false;
      if (toggleWatch.checked && gen === traceGeneration) scheduleNextWatchTick();
    }
  }

  function applyWatchDiff(prev, next) {
    const prevNodes = prev?.nodes || {};
    const nextNodes = next?.nodes || {};
    const prevEdges = new Set((prev?.edges || []).map(edgeKey));
    const addedNodes = [];
    const addedEdges = [];
    const confirmedNow = [];

    for (const [txid, node] of Object.entries(nextNodes)) {
      if (!prevNodes[txid]) {
        addedNodes.push(txid);
      } else {
        const oldKind = prevNodes[txid]?.tx?.status?.kind;
        const newKind = node?.tx?.status?.kind;
        if (oldKind === "mempool" && newKind === "confirmed") {
          confirmedNow.push({ txid, height: node.tx.status.block_height });
        }
      }
    }
    for (const e of next?.edges || []) {
      const k = edgeKey(e);
      if (!prevEdges.has(k)) addedEdges.push(k);
    }

    if (addedNodes.length > 0 || addedEdges.length > 0 || confirmedNow.length > 0) {
      newlyAddedNodes = new Set(addedNodes);
      newlyAddedEdges = new Set(addedEdges);
      currentGraph = next;
      // Preserve pan/zoom viewport while updating graph in place
      renderGraph(currentGraph, false);
      updateHudSummary(currentGraph);

      if (addedNodes.length > 0) {
        showToast(
          `Watch: ${addedNodes.length} new transaction${addedNodes.length === 1 ? "" : "s"} detected (${shortTxid(addedNodes[0])})`,
          "ok"
        );
      }
      for (const c of confirmedNow) {
        showToast(
          `Watch: ${shortTxid(c.txid)} confirmed in block #${Number(c.height).toLocaleString("en-US")}`,
          "ok"
        );
      }
      if (watchPulseTimer) clearTimeout(watchPulseTimer);
      const gen = traceGeneration;
      watchPulseTimer = setTimeout(() => {
        watchPulseTimer = null;
        if (gen !== traceGeneration) return;
        newlyAddedNodes.clear();
        newlyAddedEdges.clear();
        if (currentGraph) renderGraph(currentGraph, false);
      }, 6500);
    } else {
      // Quietly update tip height metadata if it moved without affecting this graph
      currentGraph = next;
      updateHudSummary(currentGraph);
    }
  }

  toggleWatch.addEventListener("change", () => {
    if (toggleWatch.checked) {
      if (!canWatch()) {
        toggleWatch.checked = false;
        stopWatch();
        return;
      }
      showToast(`Watching frontier every ${watchIntervalSel.value}s`, "ok");
      scheduleNextWatchTick();
    } else {
      stopWatch();
    }
  });

  watchIntervalSel.addEventListener("change", () => {
    if (toggleWatch.checked) scheduleNextWatchTick();
  });

  document.addEventListener("visibilitychange", () => {
    if (!toggleWatch.checked) return;
    if (document.visibilityState === "hidden") {
      clearWatchTimers();
      abortActiveWatchPoll();
      watchStatus.textContent = "paused (tab hidden)";
    } else {
      scheduleNextWatchTick();
    }
  });

  // --- Running Traces via SSE ---
  function buildRequestPayload() {
    const seed = seedInput.value.trim();
    if (!seed) throw new Error("Enter a seed txid or txid:vout");
    const req = {
      seed,
      config: {
        direction: selectedDirection,
        max_depth: Number(depthInput.value) || 0,
        max_nodes: Number(maxNodesInput.value) || 40,
        min_value_sats: Number(minSatsInput.value) || 0,
        max_hub_fanout: Number(fanoutInput.value) || 20,
        stop_at_coinjoin: stopCjCheck.checked,
        follow_policy: followSel.value,
        cluster_mode: clusterSel.value,
      },
      collapsed: false,
      format: "json",
    };
    const labels = bip329Input.value.trim();
    if (labels && !healthSnapshot?.public_mode) req.bip329_jsonl = labels;
    if (loadedBundle) req.bundle = loadedBundle;
    return req;
  }

  function cancelActiveTrace() {
    if (activeAbort) {
      activeAbort.abort();
      activeAbort = null;
    }
  }

  cancelBtn.addEventListener("click", cancelActiveTrace);
  sseCancelBtn.addEventListener("click", cancelActiveTrace);

  async function executeTrace(reqOverride = null) {
    abortActiveWatchPoll();
    cancelActiveTrace();
    let req;
    try {
      req = reqOverride || buildRequestPayload();
    } catch (err) {
      showToast(err.message, "err");
      return;
    }

    const gen = ++traceGeneration;
    const controller = new AbortController();
    activeAbort = controller;
    runBtn.disabled = true;
    cancelBtn.classList.remove("hidden");
    sseHud.classList.remove("hidden");
    sseText.textContent = "Starting trace…";

    try {
      const graph = await streamTrace(req, {
        signal: controller.signal,
        onProgress: (p) => {
          if (gen !== traceGeneration) return;
          sseText.textContent = `Wave ${p.current_depth} · ${p.nodes_visited} nodes · ${p.edges_recorded} edges · frontier ${p.frontier_size}`;
        },
      });
      if (gen !== traceGeneration) return;
      lastRequest = req;
      currentGraph = graph;
      newlyAddedNodes.clear();
      newlyAddedEdges.clear();
      selectedId = null;
      inspector.classList.add("hidden");
      emptyOverlay.classList.add("hidden");
      renderGraph(graph, true);
      updateHudSummary(graph);
      for (const b of exportButtons) b.disabled = false;
      updateWatchAvailability();
      if (toggleWatch.checked && canWatch()) scheduleNextWatchTick();
    } catch (err) {
      if (gen !== traceGeneration) return;
      if (err.name === "AbortError") {
        showToast("Trace cancelled", "info");
      } else {
        showToast(`Trace failed: ${err.message}`, "err");
      }
    } finally {
      if (activeAbort === controller) activeAbort = null;
      if (gen === traceGeneration) {
        runBtn.disabled = false;
        cancelBtn.classList.add("hidden");
        sseHud.classList.add("hidden");
      }
    }
  }

  form.addEventListener("submit", (e) => {
    e.preventDefault();
    executeTrace();
  });

  function loadDemoTrace() {
    loadedBundle = SAMPLE_TRACE.bundle;
    seedInput.value = SAMPLE_TRACE.seed;
    bip329Input.value = healthSnapshot?.public_mode ? "" : SAMPLE_TRACE.bip329_jsonl;
    bundleStatus.textContent = `Loaded built-in bidirectional demo (${loadedBundle.length} txs)`;
    bundleClearBtn.classList.remove("hidden");
    selectedDirection = "bidirectional";
    for (const b of dirButtons) b.classList.toggle("active", b.dataset.dir === "bidirectional");
    const maxD = Number(depthInput.max) || 4;
    const targetDepth = String(Math.min(4, maxD));
    depthInput.value = targetDepth;
    depthVal.textContent = targetDepth;
    stopCjCheck.checked = true;
    executeTrace();
  }

  demoBtn.addEventListener("click", loadDemoTrace);
  emptyDemoBtn.addEventListener("click", loadDemoTrace);
  emptyFocusSeed.addEventListener("click", () => {
    rail.classList.remove("hidden");
    expandRailBtn.classList.add("hidden");
    hudTop.classList.remove("with-expand");
    seedInput.focus();
  });

  // --- Exports ---
  for (const btn of exportButtons) {
    btn.addEventListener("click", async () => {
      if (!lastRequest || !currentGraph) return;
      const fmt = btn.dataset.traceExport;
      try {
        const payload = await postJson(
          "/api/v1/trace",
          {
            ...lastRequest,
            collapsed: toggleCollapse.checked,
            format: fmt,
          },
          { expectText: true }
        );
        const ext = fmt === "mermaid" ? "mmd" : fmt;
        const mime =
          fmt === "json"
            ? "application/json;charset=utf-8"
            : fmt === "csv"
              ? "text/csv;charset=utf-8"
              : "text/plain;charset=utf-8";
        const seedShort = (currentGraph.seed?.txid || currentGraph.seed?.outpoint || "trace").slice(0, 12);
        downloadText(`pathfinder-trace-${seedShort}.${ext}`, payload, mime);
        showToast(`Exported ${fmt.toUpperCase()} graph`, "ok");
      } catch (err) {
        showToast(`Export failed: ${err.message}`, "err");
      }
    });
  }

  // --- HUD Summary ---
  function updateHudSummary(graph) {
    const s = graph.stats || {};
    const m = graph.metadata || {};
    const tip = m.tip_height != null ? ` · tip #${Number(m.tip_height).toLocaleString("en-US")}` : "";
    const peels = graph.peel_chains?.length ? ` · ${graph.peel_chains.length} peel chain` : "";
    const warnCount = graph.warnings?.length ? ` · ${graph.warnings.length} warn` : "";
    hudSummary.textContent = `${s.nodes_visited ?? 0} nodes · ${s.edges_recorded ?? 0} edges · depth ${s.max_depth_reached ?? 0} (${s.stop_reason || "done"})${peels}${warnCount}${tip}`;
  }

  // --- Layered Left-to-Right SVG Graph Layout & Renderer ---
  function renderGraph(graph, shouldFit) {
    clearEl(viewport);
    const nodesMap = graph.nodes || {};
    const allEdges = graph.edges || [];
    const seedTxid = graph.seed?.txid || (graph.seed?.outpoint || "").split(":")[0];
    const useCollapse = toggleCollapse.checked && (graph.peel_chains || []).length > 0;
    const useClusters = toggleClusters.checked;

    // Build cluster color lookup by txid & script_pubkey
    const scriptToCluster = new Map();
    const txToCluster = new Map();
    for (const cl of graph.clusters || []) {
      for (const s of cl.scripts || []) scriptToCluster.set(s, cl.cluster_id);
      for (const t of cl.txids || []) {
        if (!txToCluster.has(t)) txToCluster.set(t, cl.cluster_id);
      }
    }

    // Build peel-chain collapse mapping when enabled
    const txToPeel = new Map();
    const peelGroups = new Map();
    if (useCollapse) {
      for (const chain of graph.peel_chains || []) {
        const pid = `peel:${chain.group_id}`;
        peelGroups.set(pid, chain);
        for (const txid of chain.txids || []) txToPeel.set(txid, pid);
      }
    }

    // Determine visible items (tx nodes + peel super-nodes)
    const displayItems = new Map();
    for (const [txid, node] of Object.entries(nodesMap)) {
      if (txToPeel.has(txid)) continue;
      displayItems.set(txid, { kind: "tx", id: txid, node });
    }
    for (const [pid, chain] of peelGroups.entries()) {
      displayItems.set(pid, { kind: "peel", id: pid, chain });
    }

    // Deduplicate visible edges (collapsing internal peel edges)
    const displayEdges = [];
    const seenEdgeKeys = new Set();
    for (const e of allEdges) {
      const fromTx = (e.outpoint || "").split(":")[0];
      const toTx = e.spending_txid;
      const src = txToPeel.get(fromTx) || fromTx;
      const dst = txToPeel.get(toTx) || toTx;
      if (!displayItems.has(src) || !displayItems.has(dst) || src === dst) continue;
      const dk = `${src}->${dst}:${e.outpoint}`;
      if (seenEdgeKeys.has(dk)) continue;
      seenEdgeKeys.add(dk);
      displayEdges.push({ src, dst, edge: e, key: edgeKey(e) });
    }

    // Compute signed column (ancestors negative on left, seed 0 center, descendants positive on right)
    const colOf = new Map();
    for (const [id, item] of displayItems.entries()) {
      if (item.kind === "tx") {
        const d = item.node.depth || 0;
        const role = item.node.role;
        const col = role === "seed" ? 0 : role === "ancestor" ? -d : role === "descendant" ? d : d;
        colOf.set(id, col);
      } else {
        // Place peel super-node at the average signed column of its member txs
        const cols = (item.chain.txids || [])
          .map((t) => {
            const n = nodesMap[t];
            if (!n) return 0;
            return n.role === "ancestor" ? -(n.depth || 1) : n.role === "descendant" ? (n.depth || 1) : 0;
          });
        const avg = cols.length ? Math.round(cols.reduce((a, b) => a + b, 0) / cols.length) : -1;
        colOf.set(id, avg);
      }
    }

    // Group by column and sort deterministically
    const cols = new Map();
    for (const [id, col] of colOf.entries()) {
      if (!cols.has(col)) cols.set(col, []);
      cols.get(col).push(id);
    }
    const sortedCols = [...cols.keys()].sort((a, b) => a - b);

    const NODE_W = 204;
    const NODE_H = 66;
    const COL_GAP = 285;
    const ROW_GAP = 94;
    const positions = new Map();

    let minX = Infinity;
    let minY = Infinity;
    let maxX = -Infinity;
    let maxY = -Infinity;

    for (let ci = 0; ci < sortedCols.length; ci++) {
      const colKey = sortedCols[ci];
      const ids = cols.get(colKey).sort((a, b) => {
        if (a === seedTxid) return -1;
        if (b === seedTxid) return 1;
        return a.localeCompare(b);
      });
      const colH = ids.length * ROW_GAP;
      const startY = -colH / 2;
      const x = ci * COL_GAP;

      ids.forEach((id, ri) => {
        const y = startY + ri * ROW_GAP;
        positions.set(id, { x, y, w: NODE_W, h: NODE_H });
        minX = Math.min(minX, x);
        minY = Math.min(minY, y);
        maxX = Math.max(maxX, x + NODE_W);
        maxY = Math.max(maxY, y + NODE_H);
      });
    }

    contentBounds =
      minX === Infinity
        ? { minX: 0, minY: 0, maxX: 600, maxY: 300 }
        : { minX, minY, maxX, maxY };

    // Draw edges first (behind nodes)
    const edgeLayer = svgEl("g", { class: "edge-layer" });
    for (const de of displayEdges) {
      const p1 = positions.get(de.src);
      const p2 = positions.get(de.dst);
      if (!p1 || !p2) continue;

      const x1 = p1.x + p1.w;
      const y1 = p1.y + p1.h / 2;
      const x2 = p2.x;
      const y2 = p2.y + p2.h / 2;
      const dx = Math.max(48, Math.abs(x2 - x1) * 0.45);
      const pathD = `M ${x1} ${y1} C ${x1 + dx} ${y1}, ${x2 - dx} ${y2}, ${x2} ${y2}`;

      const isDet =
        de.edge.backward_linkability?.kind === "deterministic" ||
        de.edge.forward_linkability?.kind === "deterministic";
      const val = Math.max(1, Number(de.edge.value_sats) || 1);
      const width = Math.min(3.4, Math.max(1.1, Math.log10(val) * 0.42)).toFixed(2);
      const isNew = newlyAddedEdges.has(de.key);

      let clusterClass = "";
      if (useClusters && !isNew) {
        const cid = scriptToCluster.get(de.edge.script_pubkey);
        if (cid != null) clusterClass = `cl-${cid % CLUSTER_CLASS_COUNT}`;
      }

      const edgeClass = [
        "graph-edge",
        isDet ? "deterministic" : "probabilistic",
        clusterClass,
        selectedId === `edge:${de.key}` ? "selected" : "",
        isNew ? "new-edge" : "",
      ]
        .filter(Boolean)
        .join(" ");

      const pathEl = svgEl("path", {
        d: pathD,
        class: edgeClass,
        "stroke-width": width,
        "marker-end": "url(#arrow-det)",
        onClick: (ev) => {
          ev.stopPropagation();
          selectedId = `edge:${de.key}`;
          renderGraph(graph, false);
          openEdgeInspector(de.edge);
        },
      });
      edgeLayer.appendChild(pathEl);

      // Edge satoshi label centered on curve
      const midX = (x1 + x2) / 2;
      const midY = (y1 + y2) / 2 - 6;
      edgeLayer.appendChild(
        svgEl("text", {
          x: midX,
          y: midY,
          "text-anchor": "middle",
          class: "graph-edge-label",
          text: fmtBtcShort(de.edge.value_sats),
        })
      );
    }
    viewport.appendChild(edgeLayer);

    // Draw nodes
    const nodeLayer = svgEl("g", { class: "node-layer" });
    for (const [id, item] of displayItems.entries()) {
      const pos = positions.get(id);
      if (!pos) continue;

      if (item.kind === "peel") {
        const c = item.chain;
        const g = svgEl(
          "g",
          {
            class: `graph-node${selectedId === id ? " selected" : ""}`,
            transform: `translate(${pos.x}, ${pos.y})`,
            onClick: (ev) => {
              ev.stopPropagation();
              selectedId = id;
              renderGraph(graph, false);
              openPeelInspector(c);
            },
          },
          [
            svgEl("rect", {
              x: 0,
              y: 0,
              width: pos.w,
              height: pos.h,
              rx: 6,
              class: "graph-node-card graph-peel-card",
            }),
            svgEl("text", {
              x: 12,
              y: 22,
              class: "graph-node-title",
              text: `Peel Chain · ${c.txids.length} txs`,
            }),
            svgEl("text", {
              x: 12,
              y: 39,
              class: "graph-node-sub",
              text: `${fmtBtcShort(c.start_value_sats)} → ${fmtBtcShort(c.end_value_sats)}`,
            }),
            svgEl("text", {
              x: 12,
              y: 55,
              class: "graph-node-badge",
              text: `Peeled ${fmtBtcShort(c.total_peeled_sats)} (${c.peeled_outputs?.length || 0} outs)`,
            }),
          ]
        );
        nodeLayer.appendChild(g);
        continue;
      }

      const node = item.node;
      const isSeed = id === seedTxid || node.role === "seed";
      const isNew = newlyAddedNodes.has(id);
      const vm = verdictMeta(node.audit?.summary?.level);

      // Left 3.5px stripe strictly encodes semantic priority: Seed > CoinJoin > Verdict > Cluster
      let stripeClass =
        vm.card === "lvl-high"
          ? "stripe-high"
          : vm.card === "lvl-elevated"
            ? "stripe-elevated"
            : vm.card === "lvl-strong"
              ? "stripe-strong"
              : "";
      if (isSeed) stripeClass = "stripe-seed";
      else if (node.is_coinjoin_barrier) stripeClass = "stripe-strong";
      else if (useClusters && txToCluster.has(id)) {
        stripeClass = `cl-${txToCluster.get(id) % CLUSTER_CLASS_COUNT}`;
      }

      const ioStr = `${node.tx?.tx?.input?.length ?? "?"} in / ${node.tx?.tx?.output?.length ?? "?"} out`;
      const st = node.tx?.status;
      const stShort =
        st?.kind === "confirmed" ? `#${st.block_height}` : st?.kind === "mempool" ? "mempool" : "offline";

      const tags = [];
      if (isSeed) tags.push("SEED");
      if (node.is_coinjoin_barrier) tags.push("COINJOIN");
      if (node.is_hub) tags.push("HUB");
      if (isNew) tags.push("NEW");
      if (node.local_label) tags.push(node.local_label.slice(0, 16));

      const g = svgEl(
        "g",
        {
          class: `graph-node${selectedId === id ? " selected" : ""}${isNew ? " new-node" : ""}`,
          transform: `translate(${pos.x}, ${pos.y})`,
          onClick: (ev) => {
            ev.stopPropagation();
            selectedId = id;
            renderGraph(graph, false);
            openNodeInspector(node, graph);
          },
        },
        [
          svgEl("rect", {
            x: 0,
            y: 0,
            width: pos.w,
            height: pos.h,
            rx: 6,
            class: "graph-node-card",
          }),
          svgEl("rect", {
            x: 0,
            y: 6,
            width: 3.5,
            height: pos.h - 12,
            class: stripeClass ? `graph-node-stripe ${stripeClass}` : "graph-node-stripe",
          }),
          svgEl("text", {
            x: 12,
            y: 22,
            class: "graph-node-title",
            text: shortTxid(id, 14),
          }),
          svgEl("text", {
            x: 12,
            y: 39,
            class: "graph-node-sub",
            text: `${ioStr} · ${stShort}`,
          }),
          svgEl("text", {
            x: 12,
            y: 55,
            class: "graph-node-badge",
            text: tags.length ? tags.join(" · ") : vm.label,
          }),
        ]
      );
      nodeLayer.appendChild(g);
    }
    viewport.appendChild(nodeLayer);

    if (shouldFit) fitToView();
    else applyTransform();
  }

  // --- Slide-Over Inspectors ---
  function openNodeInspector(node, graph) {
    inspector.classList.remove("hidden");
    inspTitle.textContent =
      node.role === "seed" ? "Seed Transaction" : `${capitalize(node.role)} (depth ${node.depth})`;
    inspTxid.textContent = node.txid;
    clearEl(inspBody);

    const audit = node.audit;
    const vm = verdictMeta(audit?.summary?.level);

    // Quick pivot / open audit actions
    const actions = [
      el("button", {
        type: "button",
        class: "btn btn-primary btn-sm",
        text: "Re-seed Trace Here",
        onClick: () => {
          seedInput.value = node.txid;
          executeTrace();
        },
      }),
    ];
    if (onOpenAudit) {
      actions.push(
        el("button", {
          type: "button",
          class: "btn btn-sm",
          text: "Open Full Audit",
          onClick: () => onOpenAudit(node.txid, node.tx),
        })
      );
    }
    inspBody.appendChild(el("div", { class: "row gap-6 wrap" }, actions));

    // Badges
    const badges = [el("span", { class: `badge ${vm.badge}`, text: vm.label })];
    if (node.is_coinjoin_barrier) {
      badges.push(el("span", { class: "badge badge-strong", text: "CoinJoin Barrier" }));
    }
    if (node.is_hub) {
      badges.push(el("span", { class: "badge badge-caution", text: "High-Fanout Hub" }));
    }
    if (node.local_label) {
      badges.push(el("span", { class: "badge badge-focus", text: node.local_label }));
    }
    inspBody.appendChild(el("div", { class: "row gap-6 wrap" }, badges));

    // Vitals
    inspBody.appendChild(
      el("div", { class: "panel stack gap-6" }, [
        el("div", { class: "mono", text: formatTxStatus(node.tx?.status) }),
        el("div", {
          class: "mono muted",
          text: audit
            ? `${audit.metadata.input_count} in / ${audit.metadata.output_count} out · ${audit.metadata.vsize} vB · fee ${fmtSats(audit.metadata.fee_sats)}`
            : `${node.tx?.tx?.input?.length ?? "?"} in / ${node.tx?.tx?.output?.length ?? "?"} out`,
        }),
        audit
          ? el("div", {
              class: "mono muted",
              text: `Boltzmann: ${formatBoltzmannShort(audit.boltzmann)}`,
            })
          : null,
      ])
    );

    if (audit?.summary?.headline) {
      inspBody.appendChild(
        el("div", { class: "stack gap-6" }, [
          el("strong", { text: audit.summary.headline }),
          el("p", { class: "finding-exp", text: audit.summary.adversary_narrative }),
        ])
      );
    }

    if (audit?.findings?.length) {
      inspBody.appendChild(
        el("div", { class: "stack gap-6" }, [
          el("div", { class: "field-label", text: `Findings (${audit.findings.length})` }),
          ...audit.findings.slice(0, 6).map((f) =>
            el("div", { class: "finding-card" }, [
              el("div", { class: "row gap-6 wrap" }, [
                el("span", { class: `badge ${confidenceBadgeClass(f.confidence)}`, text: f.confidence }),
                el("span", { class: "finding-title", text: f.headline }),
              ]),
            ])
          ),
        ])
      );
    }

    if (node.termini?.length) {
      inspBody.appendChild(
        el("div", { class: "stack gap-6" }, [
          el("div", { class: "field-label", text: "Branch Stops" }),
          ...node.termini.map((t) =>
            el("div", {
              class: "field-hint mono",
              text: `${t.direction} #${t.index} (${fmtBtcShort(t.value_sats)}): ${t.reason?.kind || "stopped"}`,
            })
          ),
        ])
      );
    }

    // Graph-wide retroactive risks & reachable local labels if inspecting seed
    if (node.role === "seed" && graph.flow) {
      const risks = graph.flow.retroactive_risks || [];
      if (risks.length) {
        inspBody.appendChild(
          el("div", { class: "stack gap-6" }, [
            el("div", { class: "field-label", text: `Retroactive Exposure Risks (${risks.length})` }),
            ...risks.slice(0, 8).map((r) =>
              el("div", {
                class: "field-hint mono",
                text: `[${r.direction} d=${r.hops}] ${shortTxid(r.txid, 10)}: ${r.summary}`,
              })
            ),
          ])
        );
      }
      const lbls = graph.flow.reachable_labels || [];
      if (lbls.length) {
        inspBody.appendChild(
          el("div", { class: "stack gap-6" }, [
            el("div", { class: "field-label", text: `Reachable Local Labels (${lbls.length})` }),
            ...lbls.map((l) =>
              el("div", {
                class: "field-hint mono",
                text: `[${l.direction} d=${l.hops} · ${l.link_class}] ${l.label}`,
              })
            ),
          ])
        );
      }
    }
  }

  function openPeelInspector(chain) {
    inspector.classList.remove("hidden");
    inspTitle.textContent = `Peel Chain #${chain.group_id} (${chain.txids.length} txs)`;
    inspTxid.textContent = `${fmtSats(chain.start_value_sats)} → ${fmtSats(chain.end_value_sats)}`;
    clearEl(inspBody);

    inspBody.appendChild(
      el("div", { class: "panel stack gap-6 mono" }, [
        el("div", { text: `Start value: ${fmtSats(chain.start_value_sats)}` }),
        el("div", { text: `End value:   ${fmtSats(chain.end_value_sats)}` }),
        el("div", { text: `Peeled:      ${fmtSats(chain.total_peeled_sats)} (${chain.peeled_outputs?.length || 0} outputs)` }),
        el("div", { text: `Fees paid:   ${fmtSats(chain.total_fees_sats)}` }),
      ])
    );

    inspBody.appendChild(
      el("div", { class: "stack gap-6" }, [
        el("div", { class: "field-label", text: "Member Transactions" }),
        ...chain.txids.map((txid, idx) =>
          el("div", { class: "row gap-6" }, [
            el("span", { class: "mono muted", text: `#${idx + 1}` }),
            el("button", {
              type: "button",
              class: "btn btn-ghost btn-xs mono",
              text: shortTxid(txid, 18),
              onClick: () => {
                toggleCollapse.checked = false;
                if (currentGraph) {
                  selectedId = txid;
                  renderGraph(currentGraph, true);
                  if (currentGraph.nodes[txid]) openNodeInspector(currentGraph.nodes[txid], currentGraph);
                }
              },
            }),
          ])
        ),
      ])
    );
  }

  function openEdgeInspector(edge) {
    inspector.classList.remove("hidden");
    inspTitle.textContent = "Directed UTXO Spend Edge";
    inspTxid.textContent = edge.outpoint;
    clearEl(inspBody);

    inspBody.appendChild(
      el("div", { class: "panel stack gap-6 mono" }, [
        el("div", { text: `Value:       ${fmtSats(edge.value_sats)}` }),
        el("div", { text: `Script:      ${edge.script_class}` }),
        el("div", { text: `Spent by:    ${shortTxid(edge.spending_txid, 16)} (vin #${edge.spending_vin})` }),
        el("div", { text: `Change:      ${edge.is_change_candidate ? edge.change_confidence || "yes" : "no"}` }),
        el("div", { text: `Back link:   ${edge.backward_linkability?.kind || "unknown"}` }),
        el("div", { text: `Fwd link:    ${edge.forward_linkability?.kind || "unknown"}` }),
      ])
    );
  }

  function applyHealth(health) {
    healthSnapshot = health;
    const hasOutspend = Boolean(health?.capabilities?.outspend_lookup);
    const isOfflineMode = health?.mode === "offline";
    if (!isOfflineMode && !hasOutspend && !loadedBundle) {
      dirForwardBtn.disabled = true;
      dirHint.textContent = "Forward tracing requires Electrs, Fulcrum, or Esplora (Core-only node uses Backward).";
      dirHint.classList.remove("hidden");
      if (selectedDirection === "forward") {
        selectedDirection = "backward";
        for (const b of dirButtons) b.classList.toggle("active", b.dataset.dir === "backward");
      }
    } else {
      dirForwardBtn.disabled = false;
      dirHint.classList.add("hidden");
    }

    const enforcePublicCaps = Boolean(
      health?.enforce_public_trace_caps ||
        health?.public_mode ||
        health?.privacy_tier === "public_third_party"
    );
    if (enforcePublicCaps) {
      depthInput.max = "3";
      if (Number(depthInput.value) > 3) {
        depthInput.value = "3";
        depthVal.textContent = "3";
      }
      maxNodesInput.max = "40";
      if (Number(maxNodesInput.value) > 40) maxNodesInput.value = "40";
      fanoutInput.max = "20";
      if (Number(fanoutInput.value) > 20) fanoutInput.value = "20";
    } else {
      depthInput.max = "12";
      maxNodesInput.max = "1000";
      fanoutInput.max = "500";
    }

    const isPublicMode = Boolean(health?.public_mode);
    bip329Input.disabled = isPublicMode;
    if (isPublicMode) {
      bip329Input.value = "";
      bip329Input.placeholder = "Disabled in Public Mode — keep personal wallet labels local";
    } else {
      bip329Input.placeholder = '{"type":"tx","ref":"...","label":"Exchange"}';
    }
    updateWatchAvailability();
  }

  updateWatchAvailability();

  return {
    applyHealth,
    traceSeed(seed) {
      loadedBundle = null;
      bundleClearBtn.classList.add("hidden");
      bundleStatus.textContent = "";
      seedInput.value = seed;
      executeTrace();
    },
    fitToView,
  };
}

function edgeKey(e) {
  return `${e.outpoint}->${e.spending_txid}:${e.spending_vin}`;
}

function capitalize(s) {
  return s ? s[0].toUpperCase() + s.slice(1) : "";
}
