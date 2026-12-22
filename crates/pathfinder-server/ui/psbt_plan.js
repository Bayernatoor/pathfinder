// Offline BIP-174 PSBT Pre-Flight Checker and BIP-329 Privacy Islands / Consolidation Planner.

import {
  clearEl,
  downloadText,
  el,
  fmtSats,
  postJson,
  postPsbtBinary,
  shortTxid,
  showToast,
} from "./api.js";
import { renderAuditReport } from "./audit.js";
import { SAMPLE_PLANNER, SAMPLE_PSBT } from "./samples.js";

export function initPsbtWorkspace() {
  const dropzone = document.getElementById("psbt-dropzone");
  const fileInput = document.getElementById("psbt-file-input");
  const form = document.getElementById("psbt-form");
  const textEl = document.getElementById("psbt-text");
  const netSel = document.getElementById("psbt-network");
  const tipEl = document.getElementById("psbt-tip");
  const demoBtn = document.getElementById("psbt-demo-btn");
  const runBtn = document.getElementById("psbt-run-btn");
  const notice = document.getElementById("psbt-public-notice");
  const errBox = document.getElementById("psbt-error");
  const content = document.getElementById("psbt-content");

  // Fail closed until `/api/v1/health` confirms this server is NOT running in `--public-mode`.
  let healthReady = false;
  let publicMode = true;
  let lastPsbtPayload = null;
  fileInput.disabled = true;
  runBtn.disabled = true;

  function showErr(msg) {
    errBox.textContent = msg;
    errBox.classList.remove("hidden");
  }
  function clearErr() {
    errBox.textContent = "";
    errBox.classList.add("hidden");
  }

  function ensureUploadsAllowed() {
    if (!healthReady) {
      showErr("Waiting for server posture check (/api/v1/health) before sending local PSBT files.");
      return false;
    }
    if (publicMode) {
      showErr(
        "Public Mode active: server-side PSBT uploads are disabled so unsigned transactions never leave your machine."
      );
      return false;
    }
    return true;
  }

  async function inspectText(psbtStr) {
    clearErr();
    if (!ensureUploadsAllowed()) return;
    if (!psbtStr.trim()) {
      showErr("Paste a Base64 or hex BIP-174 PSBT, or drop a binary .psbt file.");
      return;
    }
    const req = {
      psbt: psbtStr.trim(),
      network: netSel.value,
      tip_height: tipEl.value.trim() ? Number(tipEl.value.trim()) : undefined,
      format: "json",
    };
    lastPsbtPayload = { kind: "json", req };
    clearEl(content);
    content.appendChild(el("div", { class: "panel muted mono", text: "Auditing PSBT…" }));
    try {
      const report = await postJson("/api/v1/psbt", req);
      renderAuditReport(content, report, {
        onExport: (fmt) => exportPsbt(report.txid, fmt),
      });
    } catch (err) {
      clearEl(content);
      showErr(err.message || "PSBT audit failed");
    }
  }

  async function inspectFile(file) {
    clearErr();
    if (!ensureUploadsAllowed()) return;
    const buf = new Uint8Array(await file.arrayBuffer());
    const isBinary =
      buf.length >= 5 &&
      buf[0] === 0x70 &&
      buf[1] === 0x73 &&
      buf[2] === 0x62 &&
      buf[3] === 0x74 &&
      buf[4] === 0xff;

    if (!isBinary) {
      const text = new TextDecoder("utf-8").decode(buf);
      textEl.value = text.trim();
      await inspectText(text);
      return;
    }

    const params = {
      network: netSel.value,
      tip_height: tipEl.value.trim() ? Number(tipEl.value.trim()) : undefined,
      format: "json",
    };
    lastPsbtPayload = { kind: "binary", bytes: buf, params };
    clearEl(content);
    content.appendChild(el("div", { class: "panel muted mono", text: `Auditing binary ${file.name}…` }));
    try {
      const report = await postPsbtBinary(buf, params);
      renderAuditReport(content, report, {
        onExport: (fmt) => exportPsbt(report.txid, fmt),
      });
    } catch (err) {
      clearEl(content);
      showErr(err.message || "Binary PSBT audit failed");
    }
  }

  async function exportPsbt(txid, format) {
    if (!lastPsbtPayload) return;
    try {
      let text;
      if (lastPsbtPayload.kind === "binary") {
        text = await postPsbtBinary(lastPsbtPayload.bytes, { ...lastPsbtPayload.params, format });
        if (typeof text !== "string") text = JSON.stringify(text, null, 2);
      } else {
        text = await postJson(
          "/api/v1/psbt",
          { ...lastPsbtPayload.req, format },
          { expectText: true }
        );
      }
      downloadText(`pathfinder-psbt-${(txid || "tx").slice(0, 12)}.${format}`, text);
      showToast(`Exported PSBT ${format.toUpperCase()}`, "ok");
    } catch (err) {
      showToast(`Export failed: ${err.message}`, "err");
    }
  }

  form.addEventListener("submit", (e) => {
    e.preventDefault();
    inspectText(textEl.value);
  });

  fileInput.addEventListener("change", () => {
    const file = fileInput.files?.[0];
    if (file) inspectFile(file);
  });

  dropzone.addEventListener("dragover", (e) => {
    e.preventDefault();
    if (healthReady && !publicMode) dropzone.classList.add("dragover");
  });
  dropzone.addEventListener("dragleave", () => dropzone.classList.remove("dragover"));
  dropzone.addEventListener("drop", (e) => {
    e.preventDefault();
    dropzone.classList.remove("dragover");
    if (!ensureUploadsAllowed()) return;
    const file = e.dataTransfer?.files?.[0];
    if (file) inspectFile(file);
  });

  demoBtn.addEventListener("click", () => {
    textEl.value = SAMPLE_PSBT.psbt;
    netSel.value = SAMPLE_PSBT.network;
    tipEl.value = String(SAMPLE_PSBT.tip_height);
    if (!healthReady || publicMode) {
      showToast("Public Mode: server-side PSBT uploads are disabled", "err");
    } else {
      inspectText(SAMPLE_PSBT.psbt);
    }
  });

  return {
    applyHealth(health) {
      if (!health) {
        healthReady = false;
        publicMode = true;
        fileInput.disabled = true;
        runBtn.disabled = true;
        return;
      }
      healthReady = true;
      publicMode = Boolean(health.public_mode);
      fileInput.disabled = publicMode;
      if (publicMode) {
        notice.textContent =
          "Public Mode active: server-side PSBT uploads are disabled so personal unsigned transactions never leave your machine. Run pathfinder-cli psbt locally or connect to your sovereign Start9/Umbrel instance.";
        notice.classList.remove("hidden");
        runBtn.disabled = true;
      } else {
        notice.classList.add("hidden");
        runBtn.disabled = false;
      }
    },
    inspectPsbtString(raw) {
      textEl.value = raw;
      inspectText(raw);
    },
  };
}

export function initPlannerWorkspace() {
  const utxosEl = document.getElementById("plan-utxos");
  const bip329El = document.getElementById("plan-bip329");
  const discoverBtn = document.getElementById("plan-discover-btn");
  const simBtn = document.getElementById("plan-sim-btn");
  const demoBtn = document.getElementById("plan-demo-btn");
  const feeNowEl = document.getElementById("plan-fee-now");
  const feeFutureEl = document.getElementById("plan-fee-future");
  const destSel = document.getElementById("plan-dest-script");
  const notice = document.getElementById("plan-public-notice");
  const errBox = document.getElementById("plan-error");
  const content = document.getElementById("plan-content");

  // Fail closed until `/api/v1/health` confirms this server is NOT running in `--public-mode`.
  let healthReady = false;
  let publicMode = true;
  let loadedUtxos = [];
  let selectedOutpoints = new Set();
  discoverBtn.disabled = true;
  simBtn.disabled = true;

  function showErr(msg) {
    errBox.textContent = msg;
    errBox.classList.remove("hidden");
  }
  function clearErr() {
    errBox.textContent = "";
    errBox.classList.add("hidden");
  }

  function ensurePlanUploadsAllowed() {
    if (!healthReady) {
      showErr("Waiting for server posture check (/api/v1/health) before sending wallet UTXOs.");
      return false;
    }
    if (publicMode) {
      showErr(
        "Public Mode active: server-side UTXO/BIP-329 uploads are disabled so personal wallet labels stay strictly on your device."
      );
      return false;
    }
    return true;
  }

  function parseInputs() {
    const raw = utxosEl.value.trim();
    if (!raw) throw new Error("Paste WalletUtxo array JSON or load the sample wallet.");
    const utxos = JSON.parse(raw);
    if (!Array.isArray(utxos) || utxos.length === 0) {
      throw new Error("Wallet UTXO inventory must be a non-empty JSON array.");
    }
    return {
      utxos,
      bip329_jsonl: bip329El.value.trim() || undefined,
    };
  }

  async function runPlan(simulateSelected) {
    clearErr();
    if (!ensurePlanUploadsAllowed()) return;
    let parsed;
    try {
      parsed = parseInputs();
    } catch (err) {
      showErr(err.message);
      return;
    }

    loadedUtxos = parsed.utxos;
    const req = {
      utxos: parsed.utxos,
      bip329_jsonl: parsed.bip329_jsonl,
      selected_outpoints: simulateSelected ? [...selectedOutpoints] : [],
      target_fee_rate_sat_vb: Number(feeNowEl.value) || 0,
      future_fee_rate_sat_vb: Number(feeFutureEl.value) || 0,
      destination_script_class: destSel.value,
    };

    try {
      const resp = await postJson("/api/v1/plan", req);
      renderPlan(resp);
    } catch (err) {
      showErr(err.message || "Planner request failed");
    }
  }

  function renderPlan(resp) {
    clearEl(content);
    const islands = resp.islands || [];
    const utxoByOp = new Map(loadedUtxos.map((u) => [u.outpoint, u]));

    const islandsCol = el("div", { class: "stack gap-10" }, [
      el("div", { class: "row gap-8" }, [
        el("strong", { text: `On-Chain Privacy Islands (${islands.length})` }),
        el("span", {
          class: "muted",
          text: "Select UTXOs across islands to simulate consolidation fees and tag crossings",
        }),
      ]),
      el(
        "div",
        { class: "island-grid" },
        islands.map((isl) => {
          const tagBadges = (isl.tags || []).map((t) => {
            const lower = t.toLowerCase();
            const cls =
              lower === "kyc" || lower === "exchange"
                ? "badge-high"
                : lower === "coinjoin"
                  ? "badge-strong"
                  : "";
            return el("span", { class: `badge ${cls}`, text: t });
          });

          return el("div", { class: "island-card" }, [
            el("div", { class: "row gap-8 justify-between" }, [
              el("strong", { text: `Island #${isl.island_id}` }),
              el("span", { class: "mono muted", text: fmtSats(isl.total_sats) }),
            ]),
            tagBadges.length ? el("div", { class: "row gap-6 wrap" }, tagBadges) : null,
            ...isl.outpoints.map((op) => {
              const u = utxoByOp.get(op);
              const cb = el("input", { type: "checkbox" });
              cb.checked = selectedOutpoints.has(op);
              cb.addEventListener("change", () => {
                if (cb.checked) selectedOutpoints.add(op);
                else selectedOutpoints.delete(op);
                simBtn.disabled = publicMode || selectedOutpoints.size === 0;
              });
              return el("label", { class: "utxo-row" }, [
                cb,
                el("div", { class: "stack gap-6 flex-1" }, [
                  el("span", { class: "mono", text: shortTxid(op, 22) }),
                  el("span", {
                    class: "muted mono",
                    text: u ? `${fmtSats(u.value_sats)} · ${u.script_class}` : "",
                  }),
                ]),
              ]);
            }),
            isl.labels?.length
              ? el("div", { class: "field-hint", text: `Labels: ${isl.labels.join(" · ")}` })
              : null,
          ]);
        })
      ),
    ]);

    const simCol = el("div", { class: "stack gap-12" });
    if (resp.plan) {
      const p = resp.plan;
      simCol.appendChild(
        el("div", { class: "panel stack gap-10" }, [
          el("div", { class: "row gap-8 justify-between" }, [
            el("strong", { text: "Consolidation Simulation" }),
            el("span", { class: "mono badge", text: `${p.input_count} inputs` }),
          ]),
          el("div", { class: "stack gap-6 mono" }, [
            el("div", { text: `Total input:    ${fmtSats(p.total_input_sats)}` }),
            el("div", { text: `Est. vsize:     ${p.consolidation_vbytes} vB` }),
            el("div", { text: `Fee today:      ${fmtSats(p.consolidation_fee_sats)}` }),
            el("div", { text: `Net output:     ${fmtSats(p.consolidated_output_sats)}` }),
            el("div", {
              text: `Future savings: ${p.net_future_savings_sats >= 0 ? "+" : ""}${fmtSats(p.net_future_savings_sats)}`,
            }),
            el("div", { text: `Islands merged: ${p.islands_merged?.length || 0}` }),
          ]),
          ...(p.tag_crossings || []).map((tc) =>
            el("div", { class: "alert alert-danger" }, [
              el("strong", { text: `Tag Crossing (${tc.tag_a} + ${tc.tag_b}): ` }),
              el("span", { text: tc.explanation }),
            ])
          ),
          ...(p.frozen_or_dust_warnings || []).map((w) =>
            el("div", { class: "alert alert-caution", text: w })
          ),
        ])
      );

      if (p.simulated_audit) {
        const simAuditWrap = el("div");
        renderAuditReport(simAuditWrap, p.simulated_audit, {});
        simCol.appendChild(
          el("details", { class: "drawer" }, [
            el("summary", { text: "Inspect Simulated Consolidation Transaction Audit" }),
            el("div", { class: "drawer-body" }, [simAuditWrap]),
          ])
        );
      }
    } else {
      simCol.appendChild(
        el("div", {
          class: "panel muted",
          text: "Check two or more UTXOs in the Privacy Islands grid, then click “Simulate Selected Consolidation” to evaluate fee savings and privacy tag crossings.",
        })
      );
    }

    content.appendChild(islandsCol);
    content.appendChild(simCol);
    simBtn.disabled = publicMode || selectedOutpoints.size === 0;
  }

  discoverBtn.addEventListener("click", () => runPlan(false));
  simBtn.addEventListener("click", () => runPlan(true));

  demoBtn.addEventListener("click", () => {
    utxosEl.value = JSON.stringify(SAMPLE_PLANNER.utxos, null, 2);
    bip329El.value = SAMPLE_PLANNER.bip329_jsonl;
    selectedOutpoints = new Set(SAMPLE_PLANNER.utxos.map((u) => u.outpoint));
    if (!healthReady || publicMode) {
      showToast("Public Mode: server-side UTXO/BIP-329 uploads are disabled", "err");
    } else {
      runPlan(true);
    }
  });

  return {
    applyHealth(health) {
      if (!health) {
        healthReady = false;
        publicMode = true;
        discoverBtn.disabled = true;
        simBtn.disabled = true;
        return;
      }
      healthReady = true;
      publicMode = Boolean(health.public_mode);
      if (publicMode) {
        notice.textContent =
          "Public Mode active: server-side UTXO/BIP-329 uploads are disabled so personal wallet labels stay strictly on your device. Run pathfinder-cli plan locally or connect to your sovereign node.";
        notice.classList.remove("hidden");
        discoverBtn.disabled = true;
        simBtn.disabled = true;
      } else {
        notice.classList.add("hidden");
        discoverBtn.disabled = false;
        simBtn.disabled = selectedOutpoints.size === 0;
      }
    },
  };
}
