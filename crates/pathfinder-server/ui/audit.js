// Single-transaction 3-layer privacy audit renderer:
// Layer 1 Verdict + Vitals, Input->Output Flow SVG, Boltzmann Matrix Heatmap,
// Layer 2 Heuristic Evidence Cards, and Blind Change / Wallet Fingerprint rail.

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
  svgEl,
  verdictMeta,
} from "./api.js";
import { SAMPLE_AUDIT } from "./samples.js";

const CONF_ORDER = {
  deterministic: 0,
  high: 1,
  medium: 2,
  low: 3,
  informational: 4,
};

export function initAuditWorkspace({ onTraceTx }) {
  const form = document.getElementById("audit-form");
  const txidInput = document.getElementById("audit-txid-input");
  const ssrCheck = document.getElementById("audit-ssr-bounds");
  const hexForm = document.getElementById("audit-hex-form");
  const rawHexEl = document.getElementById("audit-raw-hex");
  const prevoutsEl = document.getElementById("audit-prevouts");
  const networkEl = document.getElementById("audit-network");
  const demoBtn = document.getElementById("audit-demo-btn");
  const errBox = document.getElementById("audit-error");
  const content = document.getElementById("audit-content");

  let lastRequest = null;

  function showError(msg) {
    errBox.textContent = msg;
    errBox.classList.remove("hidden");
  }

  function clearError() {
    errBox.textContent = "";
    errBox.classList.add("hidden");
  }

  async function runAudit(reqBody) {
    clearError();
    lastRequest = { ...reqBody };
    clearEl(content);
    content.appendChild(
      el("div", { class: "panel muted mono", text: "Running Boltzmann & 14-heuristic privacy audit..." })
    );
    try {
      const report = await postJson("/api/v1/audit", { ...reqBody, format: "json" });
      renderAuditReport(content, report, {
        onTraceTx,
        onExport: (fmt) => exportAudit(lastRequest, report.txid, fmt),
      });
    } catch (err) {
      clearEl(content);
      showError(err.message || "Audit failed");
    }
  }

  async function exportAudit(reqBody, txid, format) {
    if (!reqBody) return;
    try {
      const text = await postJson(
        "/api/v1/audit",
        { ...reqBody, format },
        { expectText: true }
      );
      const ext = format === "json" ? "json" : format;
      const mime =
        format === "json"
          ? "application/json;charset=utf-8"
          : format === "csv"
            ? "text/csv;charset=utf-8"
            : "text/plain;charset=utf-8";
      downloadText(`pathfinder-audit-${txid.slice(0, 12)}.${ext}`, text, mime);
      showToast(`Exported ${format.toUpperCase()} report`, "ok");
    } catch (err) {
      showToast(`Export failed: ${err.message}`, "err");
    }
  }

  form.addEventListener("submit", (e) => {
    e.preventDefault();
    const txid = txidInput.value.trim();
    if (!txid) {
      showError("Enter a 64-character transaction ID, or use Offline Raw Hex below.");
      return;
    }
    runAudit({ txid, ssr_bounds: ssrCheck.checked });
  });

  hexForm.addEventListener("submit", (e) => {
    e.preventDefault();
    const rawHex = rawHexEl.value.trim();
    if (!rawHex) {
      showError("Paste raw consensus transaction hex.");
      return;
    }
    let prevouts = undefined;
    const prevRaw = prevoutsEl.value.trim();
    if (prevRaw) {
      try {
        prevouts = JSON.parse(prevRaw);
      } catch (err) {
        showError(`Invalid prevouts JSON: ${err.message}`);
        return;
      }
    }
    runAudit({
      raw_hex: rawHex,
      prevouts,
      network: networkEl.value,
      ssr_bounds: ssrCheck.checked,
    });
  });

  demoBtn.addEventListener("click", () => {
    rawHexEl.value = SAMPLE_AUDIT.raw_hex;
    prevoutsEl.value = JSON.stringify(SAMPLE_AUDIT.prevouts);
    networkEl.value = SAMPLE_AUDIT.network;
    runAudit({
      raw_hex: SAMPLE_AUDIT.raw_hex,
      prevouts: SAMPLE_AUDIT.prevouts,
      network: SAMPLE_AUDIT.network,
      ssr_bounds: ssrCheck.checked,
    });
  });

  return {
    auditTxid(txid) {
      txidInput.value = txid;
      runAudit({ txid, ssr_bounds: ssrCheck.checked });
    },
    auditRawHex(hex) {
      rawHexEl.value = hex;
      prevoutsEl.value = "";
      runAudit({ raw_hex: hex, network: networkEl.value, ssr_bounds: ssrCheck.checked });
    },
    auditResolvedTx(resolvedTx) {
      if (resolvedTx?.txid) txidInput.value = resolvedTx.txid;
      runAudit({ resolved_tx: resolvedTx, ssr_bounds: ssrCheck.checked });
    },
  };
}

export function renderAuditReport(container, report, { onTraceTx, onExport } = {}) {
  clearEl(container);
  const vm = verdictMeta(report.summary?.level);
  const meta = report.metadata || {};

  // Cross-highlight registry shared between Input->Output Flow SVG and Boltzmann Matrix
  const highlightTargets = {
    row: new Map(), // vin -> Element[]
    col: new Map(), // vout -> Element[]
    pair: new Map(), // `${vin}:${vout}` -> Element[]
  };

  function registerHighlight(kind, key, node) {
    const bucket = highlightTargets[kind];
    if (!bucket || key == null) return;
    if (!bucket.has(key)) bucket.set(key, []);
    bucket.get(key).push(node);
  }

  function setHighlight(vin, vout, active) {
    const toggle = (nodes) => {
      if (!nodes) return;
      for (const n of nodes) {
        n.classList.toggle("active", active);
        n.classList.toggle("highlight", active);
      }
    };
    if (vin != null && vout != null) {
      toggle(highlightTargets.pair.get(`${vin}:${vout}`));
      toggle(highlightTargets.row.get(vin));
      toggle(highlightTargets.col.get(vout));
    } else if (vin != null) {
      toggle(highlightTargets.row.get(vin));
      for (const [k, nodes] of highlightTargets.pair.entries()) {
        if (k.startsWith(`${vin}:`)) toggle(nodes);
      }
    } else if (vout != null) {
      toggle(highlightTargets.col.get(vout));
      for (const [k, nodes] of highlightTargets.pair.entries()) {
        if (k.endsWith(`:${vout}`)) toggle(nodes);
      }
    }
  }

  // --- Layer 1: Adversary Verdict Banner ---
  const statusText = formatTxStatus(report.status);
  const feeText =
    meta.fee_sats != null
      ? `${fmtSats(meta.fee_sats)}${meta.fee_rate_sat_vb != null ? ` (${Number(meta.fee_rate_sat_vb).toFixed(2)} sat/vB)` : ""}`
      : "Unknown (missing prevouts)";
  const entropySummary = formatBoltzmannShort(report.boltzmann);

  const verdictHeader = el("div", { class: "row gap-8 wrap" }, [
    el("span", { class: `badge ${vm.badge}`, text: vm.label }),
    el("strong", { text: report.summary?.headline || "Privacy Audit" }),
    el("span", { class: "mono muted", text: report.txid || "" }),
  ]);

  const takeaways = (report.summary?.key_takeaways || []).map((t) =>
    el("li", { text: t })
  );

  const verdictCard = el("div", { class: `verdict-card ${vm.card}` }, [
    verdictHeader,
    el("p", { class: "finding-exp", text: report.summary?.adversary_narrative || "" }),
    takeaways.length > 0 ? el("ul", { class: "caveat-list" }, takeaways) : null,
    el("div", { class: "vitals-bar" }, [
      vital("Status", statusText),
      vital("Shape", `${meta.input_count ?? "?"} in / ${meta.output_count ?? "?"} out`),
      vital("Size", `${meta.vsize ?? "?"} vB${meta.is_estimated_size ? " (est.)" : ""}`),
      vital("Fee", feeText),
      vital("Boltzmann", entropySummary),
    ]),
  ]);

  // --- PSBT Ground Truth vs Blind Adversary Comparison (when PreBroadcastPsbt) ---
  let psbtCompare = null;
  if (report.perspective === "pre_broadcast_psbt") {
    const gt = report.psbt_ground_truth_change || [];
    const blindCands = report.change_analysis?.candidates || [];
    psbtCompare = el("div", { class: "compare-pair" }, [
      el("div", { class: "panel" }, [
        el("div", { class: "row gap-8" }, [
          el("span", { class: "badge badge-strong", text: "LOCAL PSBT GROUND TRUTH" }),
          el("strong", { text: "Cryptographically Verified Change" }),
        ]),
        gt.length > 0
          ? el(
              "div",
              { class: "stack gap-6 mt-10" },
              gt.map((c) =>
                el("div", { class: "mono" }, [
                  el("strong", { text: `vout #${c.output_index}` }),
                  ` · ${fmtSats(c.value_sats)} · `,
                  el("span", { class: "muted", text: c.derivation_path || "internal path" }),
                ])
              )
            )
          : el("p", {
              class: "muted mt-10",
              text: "No BIP-32 internal change derivation paths were cryptographically verified in this PSBT.",
            }),
      ]),
      el("div", { class: "panel" }, [
        el("div", { class: "row gap-8" }, [
          el("span", { class: "badge", text: "BLIND ADVERSARY VIEW" }),
          el("strong", { text: "What Chain Surveillance Sees" }),
        ]),
        el("p", {
          class: "finding-exp mt-10",
          text: report.change_analysis?.summary || "No change candidate inferred.",
        }),
        blindCands.length > 0
          ? el(
              "div",
              { class: "stack gap-6 mt-10" },
              blindCands.map((c) =>
                el("div", { class: "mono" }, [
                  el("span", {
                    class: `badge ${confidenceBadgeClass(c.confidence)}`,
                    text: c.confidence,
                  }),
                  ` vout #${c.output_index} (${fmtSats(c.value_sats)})`,
                ])
              )
            )
          : null,
      ]),
    ]);
  }

  // --- Visual Pair: Input->Output Flow SVG + Boltzmann Matrix ---
  const flowBox = buildIoFlowBox(report, registerHighlight, setHighlight);
  const matrixBox = buildBoltzmannMatrixBox(report, registerHighlight, setHighlight);

  // --- Layer 2: Heuristic Evidence Cards ---
  const sortedFindings = [...(report.findings || [])].sort(
    (a, b) => (CONF_ORDER[a.confidence] ?? 9) - (CONF_ORDER[b.confidence] ?? 9)
  );
  const findingsSection = el("div", { class: "stack gap-10" }, [
    el("div", { class: "row gap-8" }, [
      el("strong", { text: `Layer 2 · Heuristic Evidence (${sortedFindings.length})` }),
      el("span", { class: "muted", text: "Falsifiable structural signals with explicit false-positive caveats" }),
    ]),
    ...(sortedFindings.length > 0
      ? sortedFindings.map((f) => renderFindingCard(f))
      : [el("div", { class: "panel muted", text: "No heuristic anomalies flagged for this transaction." })]),
  ]);

  // --- Right Inspector Rail ---
  const railChildren = [];

  // Actions & Export
  const actionButtons = [];
  if (onTraceTx && report.txid && report.perspective !== "pre_broadcast_psbt") {
    actionButtons.push(
      el("button", {
        type: "button",
        class: "btn btn-primary btn-sm",
        text: "Trace This TX →",
        onClick: () => onTraceTx(report.txid),
      })
    );
  }
  if (onExport) {
    for (const fmt of ["json", "csv", "dot"]) {
      actionButtons.push(
        el("button", {
          type: "button",
          class: "btn btn-sm",
          text: fmt.toUpperCase(),
          onClick: () => onExport(fmt),
        })
      );
    }
  }
  if (actionButtons.length > 0) {
    railChildren.push(
      el("div", { class: "panel stack gap-8" }, [
        el("div", { class: "field-label", text: "Actions & Exports" }),
        el("div", { class: "row gap-6 wrap" }, actionButtons),
      ])
    );
  }

  // Blind-Adversary Change Analysis
  const ca = report.change_analysis;
  if (ca) {
    railChildren.push(
      el("div", { class: "panel stack gap-8" }, [
        el("div", { class: "field-label", text: "Blind-Adversary Change Analysis" }),
        el("p", { class: "finding-exp", text: ca.summary || "—" }),
        ...(ca.candidates || []).map((c) =>
          el("div", { class: "row gap-6 wrap mono" }, [
            el("span", {
              class: `badge ${confidenceBadgeClass(c.confidence)}`,
              text: c.confidence,
            }),
            el("span", { text: `vout #${c.output_index}` }),
            el("span", { class: "muted", text: fmtBtcShort(c.value_sats) }),
          ])
        ),
        ca.bip69_suppressed_ordering
          ? el("div", { class: "field-hint", text: "Rule 3: BIP-69 lexicographical sorting suppressed positional change heuristics." })
          : null,
        ca.cioh_broken_or_uncertain
          ? el("div", { class: "field-hint", text: "Rule 2: Collaborative structure downgraded single-owner CIOH certainty." })
          : null,
      ])
    );
  }

  // Wallet Fingerprint
  const fp = report.wallet_fingerprint;
  if (fp) {
    const chips = [
      `v${fp.tx_version}`,
      `locktime ${fp.locktime}`,
      fp.signals_rbf ? "RBF" : "non-RBF",
      fp.bip69_sorted ? "BIP-69" : "non-BIP69",
      fp.anti_fee_sniping ? "anti-fee-sniping" : "no anti-fee-sniping",
    ];
    if (fp.low_r_grinding === true) chips.push("Low-R grinding");
    if (fp.low_r_grinding === false) chips.push("non-Low-R");

    railChildren.push(
      el("div", { class: "panel stack gap-8" }, [
        el("div", { class: "field-label", text: "Wallet Fingerprint" }),
        el(
          "div",
          { class: "chip-list" },
          chips.map((c) => el("span", { class: "chip", text: c }))
        ),
        ...(fp.traits || []).map((t) => el("div", { class: "field-hint", text: `· ${t}` })),
      ])
    );
  }

  const mainCol = el("div", { class: "stack gap-12" }, [
    verdictCard,
    psbtCompare,
    el("div", { class: "viz-pair" }, [flowBox, matrixBox]),
    findingsSection,
  ]);

  const layout = el("div", { class: "audit-grid" }, [
    mainCol,
    el("div", { class: "stack gap-12" }, railChildren),
  ]);
  container.appendChild(layout);
}

function vital(label, value) {
  return el("div", { class: "vital" }, [
    el("span", { class: "vital-label", text: label }),
    el("span", { class: "vital-val", text: value }),
  ]);
}

function renderFindingCard(f) {
  const ioParts = [];
  if (f.affected_inputs?.length) ioParts.push(`in [${f.affected_inputs.join(", ")}]`);
  if (f.affected_outputs?.length) ioParts.push(`out [${f.affected_outputs.join(", ")}]`);

  return el("div", { class: "finding-card" }, [
    el("div", { class: "finding-head" }, [
      el("div", { class: "row gap-8 wrap" }, [
        el("span", { class: `badge ${confidenceBadgeClass(f.confidence)}`, text: f.confidence }),
        el("span", { class: "finding-title", text: f.headline }),
      ]),
      el("span", {
        class: "mono muted",
        text: ioParts.length ? `${f.id} · ${ioParts.join(" · ")}` : f.id,
      }),
    ]),
    el("p", { class: "finding-exp", text: f.explanation }),
    f.caveats?.length
      ? el(
          "ul",
          { class: "caveat-list" },
          f.caveats.map((c) => el("li", { text: `Caveat: ${c}` }))
        )
      : null,
    f.mitigation
      ? el("div", { class: "mitigation-note", text: `Mitigation: ${f.mitigation}` })
      : null,
  ]);
}

function buildIoFlowBox(report, registerHighlight, setHighlight) {
  const box = el("div", { class: "viz-box" }, [
    el("div", { class: "viz-head" }, [
      el("h3", { text: "Input → Output Linkability Flow" }),
      el("span", { class: "field-hint", text: "Hover I/O to inspect links" }),
    ]),
  ]);

  const inCount = Math.min(report.metadata?.input_count || 0, 14);
  const outCount = Math.min(report.metadata?.output_count || 0, 14);
  if (inCount === 0 || outCount === 0) {
    box.appendChild(el("div", { class: "muted", text: "No inputs or outputs to display." }));
    return box;
  }

  const maxRows = Math.max(inCount, outCount);
  const rowH = 34;
  const h = Math.max(120, maxRows * rowH + 24);
  const w = 440;
  const svg = svgEl("svg", { viewBox: `0 0 ${w} ${h}`, class: "io-flow-svg" });

  const changeSet = new Set(
    (report.change_analysis?.candidates || []).map((c) => c.output_index)
  );
  const bz = report.boltzmann;

  const inY = (i) => 16 + i * rowH + ((maxRows - inCount) * rowH) / 2;
  const outY = (o) => 16 + o * rowH + ((maxRows - outCount) * rowH) / 2;

  // Draw links first
  if (bz && bz.status === "computed") {
    const comb = String(bz.combinations);
    for (let r = 0; r < bz.linkability_matrix.length; r++) {
      const vin = bz.input_indices[r];
      if (vin >= inCount) continue;
      for (let c = 0; c < bz.linkability_matrix[r].length; c++) {
        const vout = bz.output_indices[c];
        if (vout >= outCount) continue;
        const prob = bz.linkability_matrix[r][c];
        const countStr = String(bz.link_counts?.[r]?.[c] ?? "0");
        if (countStr === "0" || prob <= 0) continue;
        const isDet = comb !== "0" && countStr === comb;
        const y1 = inY(vin) + 12;
        const y2 = outY(vout) + 12;
        const path = svgEl("path", {
          d: `M 128 ${y1} C 210 ${y1}, 230 ${y2}, 312 ${y2}`,
          class: `io-line${isDet ? " det" : ""}`,
          "stroke-width": isDet ? "2" : "1.4",
          "stroke-opacity": isDet ? "0.85" : String(Math.max(0.25, prob * 0.85)),
          "stroke-dasharray": isDet ? null : "4 3",
        });
        registerHighlight("pair", `${vin}:${vout}`, path);
        svg.appendChild(path);
      }
    }
  }

  for (let i = 0; i < inCount; i++) {
    const y = inY(i);
    const rect = svgEl("rect", { x: 8, y, width: 120, height: 24, rx: 4, class: "io-box" });
    const g = svgEl(
      "g",
      {
        onMouseenter: () => setHighlight(i, null, true),
        onMouseleave: () => setHighlight(i, null, false),
      },
      [rect, svgEl("text", { x: 18, y: y + 16, class: "io-text", text: `Input #${i}` })]
    );
    registerHighlight("row", i, rect);
    svg.appendChild(g);
  }

  for (let o = 0; o < outCount; o++) {
    const y = outY(o);
    const isChg = changeSet.has(o);
    const rect = svgEl("rect", { x: 312, y, width: 120, height: 24, rx: 4, class: "io-box" });
    const g = svgEl(
      "g",
      {
        onMouseenter: () => setHighlight(null, o, true),
        onMouseleave: () => setHighlight(null, o, false),
      },
      [
        rect,
        svgEl("text", {
          x: 322,
          y: y + 16,
          class: "io-text",
          text: isChg ? `Out #${o} · chg` : `Output #${o}`,
        }),
      ]
    );
    registerHighlight("col", o, rect);
    svg.appendChild(g);
  }

  box.appendChild(svg);
  if ((report.metadata?.input_count || 0) > 14 || (report.metadata?.output_count || 0) > 14) {
    box.appendChild(
      el("div", {
        class: "field-hint",
        text: `Showing first 14 I/Os (${report.metadata.input_count} in / ${report.metadata.output_count} out total).`,
      })
    );
  }
  return box;
}

function buildBoltzmannMatrixBox(report, registerHighlight, setHighlight) {
  const bz = report.boltzmann;
  const box = el("div", { class: "viz-box" }, [
    el("div", { class: "viz-head" }, [
      el("h3", { text: "Layer 3 · Exact Boltzmann Linkability Matrix" }),
      el("span", { class: "mono field-hint", text: formatBoltzmannShort(bz) }),
    ]),
  ]);

  if (!bz) {
    box.appendChild(el("div", { class: "muted", text: "Boltzmann analysis unavailable." }));
    return box;
  }

  if (bz.status === "truncated") {
    box.appendChild(
      el("div", { class: "alert alert-caution" }, [
        el("strong", { text: "Exact Boltzmann truncated under safety cap. " }),
        el("span", { text: formatTruncation(bz.reason) }),
      ])
    );
    if (bz.partial_entropy_bits != null) {
      box.appendChild(
        el("div", {
          class: "mono muted",
          text: `Partial Phase-1 estimate: H = ${Number(bz.partial_entropy_bits).toFixed(3)} bits, N = ${bz.partial_combinations}`,
        })
      );
    }
    return box;
  }

  if (bz.status === "not_applicable") {
    box.appendChild(
      el("div", {
        class: "muted",
        text: `Not applicable (${formatNotApplicable(bz.reason)}).`,
      })
    );
    return box;
  }

  const comb = String(bz.combinations);
  const headRow = el("tr", {}, [
    el("th", { text: "In \\ Out" }),
    ...(bz.output_indices || []).map((o) => el("th", { text: `#${o}` })),
  ]);

  const bodyRows = (bz.linkability_matrix || []).map((row, rIdx) => {
    const vin = bz.input_indices[rIdx];
    return el("tr", {}, [
      el("th", { text: `#${vin}` }),
      ...row.map((prob, cIdx) => {
        const vout = bz.output_indices[cIdx];
        const countStr = String(bz.link_counts?.[rIdx]?.[cIdx] ?? "0");
        const isDet = comb !== "0" && countStr === comb;
        const pct = isDet
          ? "100%"
          : countStr === "0" || prob <= 0
            ? "0%"
            : prob * 100 < 0.5
              ? "<1%"
              : prob * 100 >= 99.5
                ? ">99%"
                : `${Math.round(prob * 100)}%`;

        // Restrained monochrome-to-crimson intensity ramp via CSP-safe classes
        let shadeClass = "bz-zero";
        if (isDet) shadeClass = "bz-det";
        else if (prob >= 0.75) shadeClass = "bz-p4";
        else if (prob >= 0.45) shadeClass = "bz-p3";
        else if (prob >= 0.2) shadeClass = "bz-p2";
        else if (prob > 0) shadeClass = "bz-p1";

        const td = el("td", {
          class: `bz-cell ${shadeClass}`,
          text: pct,
          title: `in #${vin} → out #${vout}: ${countStr} / ${comb} interpretations`,
          onMouseenter: () => setHighlight(vin, vout, true),
          onMouseleave: () => setHighlight(vin, vout, false),
        });
        registerHighlight("pair", `${vin}:${vout}`, td);
        return td;
      }),
    ]);
  });

  box.appendChild(
    el("div", { class: "matrix-wrap" }, [
      el("table", { class: "bz-table" }, [
        el("thead", {}, [headRow]),
        el("tbody", {}, bodyRows),
      ]),
    ])
  );

  box.appendChild(
    el("div", {
      class: "mono field-hint",
      text: `H = ${Number(bz.entropy_bits).toFixed(3)} bits · N = ${comb} · Efficiency = ${Number(bz.wallet_efficiency).toFixed(3)} bits · Deterministic links = ${bz.deterministic_links}${bz.used_fast_path ? " [fast-path]" : ""}`,
    })
  );
  return box;
}

// Re-wire registerHighlight signature cleanly inside renderAuditReport
export function formatTxStatus(status) {
  if (!status) return "unknown";
  if (status.kind === "confirmed") {
    return `Confirmed · #${Number(status.block_height).toLocaleString("en-US")}${status.confirmations != null ? ` (${status.confirmations} conf)` : ""}`;
  }
  if (status.kind === "mempool") return "Unconfirmed (mempool)";
  if (status.kind === "unsigned_psbt") return "Unsigned PSBT (pre-broadcast)";
  return status.kind || "unknown";
}

export function formatBoltzmannShort(bz) {
  if (!bz) return "—";
  if (bz.status === "computed") {
    return `${Number(bz.entropy_bits).toFixed(2)} bits (N=${bz.combinations})`;
  }
  if (bz.status === "truncated") return "Truncated (safety cap)";
  if (bz.status === "not_applicable") return "N/A";
  return "—";
}

function formatTruncation(reason) {
  if (!reason) return "Transaction exceeds exact solver safety bounds.";
  if (typeof reason === "string") return reason;
  if (reason.txo_count != null) {
    return `${reason.txo_count} I/Os exceeds max_txos limit (${reason.limit}).`;
  }
  if (reason.limit != null) return `Exceeded step limit (${reason.limit}).`;
  return JSON.stringify(reason);
}

function formatNotApplicable(reason) {
  if (!reason) return "not applicable";
  return String(reason).replaceAll("_", " ");
}
