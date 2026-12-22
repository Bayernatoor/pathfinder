// Top-level Pathfinder Observatory coordinator:
// Workspace routing, Smart Omnibox auto-detection, live Node Health & Auth popover, and theme toggle.

import { clearEl, el, fetchHealth, setBearerToken, showToast } from "./api.js";
import { initAuditWorkspace } from "./audit.js";
import { initPlannerWorkspace, initPsbtWorkspace } from "./psbt_plan.js";
import { initTraceWorkspace } from "./trace.js";

const tabs = [...document.querySelectorAll(".mode-tabs .tab")];
const views = {
  trace: document.getElementById("view-trace"),
  audit: document.getElementById("view-audit"),
  psbt: document.getElementById("view-psbt"),
  plan: document.getElementById("view-plan"),
};

const omniboxForm = document.getElementById("omnibox-form");
const omniboxInput = document.getElementById("omnibox-input");
const publicBanner = document.getElementById("public-banner");

const nodePill = document.getElementById("node-pill");
const nodeDot = document.getElementById("node-dot");
const nodePillText = document.getElementById("node-pill-text");
const nodePopover = document.getElementById("node-popover");
const popBackend = document.getElementById("pop-backend");
const popMeta = document.getElementById("pop-meta");
const popGuidance = document.getElementById("pop-guidance");
const popError = document.getElementById("pop-error");
const popCaps = document.getElementById("pop-caps");
const popRefresh = document.getElementById("pop-refresh");
const bearerInput = document.getElementById("bearer-input");
const bearerApply = document.getElementById("bearer-apply");
const themeToggle = document.getElementById("theme-toggle");

let activeTab = "trace";

function switchTab(name) {
  if (!views[name]) return;
  activeTab = name;
  for (const t of tabs) {
    t.setAttribute("aria-selected", String(t.dataset.tab === name));
  }
  for (const [k, section] of Object.entries(views)) {
    section.classList.toggle("active", k === name);
  }
  if (name === "trace") {
    requestAnimationFrame(() => traceApi.fitToView());
  }
}

for (const t of tabs) {
  t.addEventListener("click", () => switchTab(t.dataset.tab));
}
document.getElementById("brand-home").addEventListener("click", (e) => {
  e.preventDefault();
  switchTab("trace");
});

// Initialize workspaces with clean cross-links
const auditApi = initAuditWorkspace({
  onTraceTx(txid) {
    switchTab("trace");
    traceApi.traceSeed(txid);
  },
});

const traceApi = initTraceWorkspace({
  onOpenAudit(txid, resolvedTx) {
    switchTab("audit");
    if (resolvedTx) {
      auditApi.auditResolvedTx(resolvedTx);
    } else {
      auditApi.auditTxid(txid);
    }
  },
});

const psbtApi = initPsbtWorkspace();
const plannerApi = initPlannerWorkspace();

// Smart Omnibox: auto-detect txid, txid:vout, raw consensus hex, or Base64/hex PSBT
const TXID_RE = /^[0-9a-fA-F]{64}$/;
const OUTPOINT_RE = /^[0-9a-fA-F]{64}:\d+$/;
const EVEN_HEX_RE = /^[0-9a-fA-F]+$/;

omniboxForm.addEventListener("submit", (e) => {
  e.preventDefault();
  const raw = omniboxInput.value.trim();
  if (!raw) return;

  if (raw.startsWith("cHNidP") || raw.toLowerCase().startsWith("70736274ff")) {
    switchTab("psbt");
    psbtApi.inspectPsbtString(raw);
    return;
  }
  if (OUTPOINT_RE.test(raw)) {
    switchTab("trace");
    traceApi.traceSeed(raw);
    return;
  }
  if (TXID_RE.test(raw)) {
    if (activeTab === "audit") {
      auditApi.auditTxid(raw);
    } else {
      switchTab("trace");
      traceApi.traceSeed(raw);
    }
    return;
  }
  const compact = raw.replace(/\s+/g, "");
  if (compact.length >= 120 && compact.length % 2 === 0 && EVEN_HEX_RE.test(compact)) {
    switchTab("audit");
    auditApi.auditRawHex(compact);
    return;
  }
  showToast("Paste a 64-hex txid, txid:vout, raw transaction hex, or Base64/hex PSBT.", "err");
});

// Theme toggle (dark obsidian default)
const savedTheme = (() => {
  try {
    return window.localStorage.getItem("pathfinder_theme");
  } catch {
    return null;
  }
})();
if (savedTheme === "light") {
  document.documentElement.setAttribute("data-theme", "light");
}
themeToggle.addEventListener("click", () => {
  const isLight = document.documentElement.getAttribute("data-theme") === "light";
  if (isLight) document.documentElement.removeAttribute("data-theme");
  else document.documentElement.setAttribute("data-theme", "light");
  try {
    window.localStorage.setItem("pathfinder_theme", isLight ? "dark" : "light");
  } catch {
    // Ignore storage restriction.
  }
});

// Node Status & Auth Popover
nodePill.addEventListener("click", (e) => {
  e.stopPropagation();
  const open = nodePopover.classList.toggle("hidden") === false;
  nodePill.setAttribute("aria-expanded", String(open));
});

document.addEventListener("click", (e) => {
  if (!nodePopover.classList.contains("hidden") && !nodePopover.contains(e.target) && e.target !== nodePill) {
    nodePopover.classList.add("hidden");
    nodePill.setAttribute("aria-expanded", "false");
  }
});

bearerApply.addEventListener("click", () => {
  setBearerToken(bearerInput.value);
  bearerInput.value = "";
  showToast("Bearer token applied in memory", "ok");
  refreshHealth();
});

popRefresh.addEventListener("click", refreshHealth);

async function refreshHealth() {
  nodePillText.textContent = "Probing…";
  try {
    const h = await fetchHealth();
    renderHealth(h);
    traceApi.applyHealth(h);
    psbtApi.applyHealth(h);
    plannerApi.applyHealth(h);
  } catch (err) {
    traceApi.applyHealth(null);
    psbtApi.applyHealth(null);
    plannerApi.applyHealth(null);
    nodeDot.className = "status-dot err";
    if (err.status === 401) {
      nodePillText.textContent = "Auth required";
      popBackend.textContent = "Authentication Required";
      popMeta.textContent = "HTTP 401 Unauthorized";
      popGuidance.textContent = "Enter the server Bearer API token below (kept in memory only).";
      nodePopover.classList.remove("hidden");
    } else {
      nodePillText.textContent = "Unreachable";
      popBackend.textContent = "Health Check Failed";
      popMeta.textContent = err.message || "Network error";
      popGuidance.textContent = "";
    }
  }
}

function renderHealth(h) {
  const tier = h.privacy_tier || "offline";
  const tipStr = h.tip_height != null ? ` · #${Number(h.tip_height).toLocaleString("en-US")}` : "";
  const modeLabel =
    h.public_mode
      ? "Public Mode"
      : h.mode === "offline"
        ? "Offline"
        : tier === "sovereign_local"
          ? "Sovereign Local"
          : tier === "self_hosted_tor"
            ? "Self-Hosted Tor"
            : "Public Third-Party";

  if (!h.reachable) {
    nodeDot.className = "status-dot err";
    nodePillText.textContent = `${modeLabel} · Unreachable`;
  } else if (h.public_mode || tier === "public_third_party") {
    nodeDot.className = "status-dot warn";
    nodePillText.textContent = `${modeLabel}${tipStr}`;
  } else {
    nodeDot.className = "status-dot ok";
    nodePillText.textContent = `${modeLabel}${tipStr}`;
  }

  publicBanner.classList.toggle("hidden", !h.public_mode);

  popBackend.textContent = h.backend || "offline";
  const secTip =
    h.secondary_tip_height != null
      ? ` · indexer #${Number(h.secondary_tip_height).toLocaleString("en-US")}`
      : "";
  popMeta.textContent = `${h.network || "Bitcoin"} · ${tier}${tipStr}${secTip}`;
  popGuidance.textContent = h.guidance || "";

  const errors = [h.error, h.secondary_error].filter(Boolean);
  if (errors.length) {
    popError.textContent = errors.join(" | ");
    popError.classList.remove("hidden");
  } else {
    popError.classList.add("hidden");
  }

  clearEl(popCaps);
  const caps = h.capabilities || {};
  for (const [k, v] of Object.entries(caps)) {
    popCaps.appendChild(
      el("div", { class: "cap-item mono" }, [
        el("span", { text: k }),
        el("span", { class: v ? "cap-yes" : "cap-no", text: v ? "yes" : "no" }),
      ])
    );
  }
}

// Initial health check on boot
refreshHealth();
