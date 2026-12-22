// HTTP + SSE API client and XSS-safe DOM/SVG formatting helpers.
// Bearer token is held strictly in JS module memory (never written to localStorage/sessionStorage).

let bearerToken = "";

export function setBearerToken(token) {
  bearerToken = (token || "").trim();
}

export function getBearerToken() {
  return bearerToken;
}

function authHeaders(extra = {}) {
  const headers = { ...extra };
  if (bearerToken) {
    headers["Authorization"] = `Bearer ${bearerToken}`;
  }
  return headers;
}

async function parseErrorResponse(resp) {
  let msg = `HTTP ${resp.status}`;
  let code = "http_error";
  try {
    const data = await resp.json();
    if (data && data.error) {
      msg = data.error.message || msg;
      code = data.error.code || code;
    }
  } catch {
    // Ignore non-JSON error bodies.
  }
  const err = new Error(msg);
  err.status = resp.status;
  err.code = code;
  return err;
}

export async function fetchHealth() {
  const resp = await fetch("/api/v1/health", {
    method: "GET",
    headers: authHeaders(),
    cache: "no-store",
  });
  let data = null;
  try {
    data = await resp.json();
  } catch {
    throw await parseErrorResponse(resp);
  }
  if (!resp.ok && (!data || typeof data.reachable !== "boolean")) {
    const err = new Error(data?.error?.message || `HTTP ${resp.status}`);
    err.status = resp.status;
    err.code = data?.error?.code || "http_error";
    throw err;
  }
  return data;
}

export async function postJson(path, body, { expectText = false, signal } = {}) {
  const resp = await fetch(path, {
    method: "POST",
    headers: authHeaders({ "Content-Type": "application/json" }),
    body: JSON.stringify(body),
    signal,
    cache: "no-store",
  });
  if (!resp.ok) {
    throw await parseErrorResponse(resp);
  }
  return expectText ? resp.text() : resp.json();
}

export async function postPsbtBinary(bytes, params = {}) {
  const qs = new URLSearchParams();
  if (params.network) qs.set("network", params.network);
  if (params.tip_height != null && params.tip_height !== "") qs.set("tip_height", String(params.tip_height));
  if (params.format) qs.set("format", params.format);
  const suffix = qs.toString() ? `?${qs.toString()}` : "";
  const resp = await fetch(`/api/v1/psbt${suffix}`, {
    method: "POST",
    headers: authHeaders({ "Content-Type": "application/octet-stream" }),
    body: bytes,
    cache: "no-store",
  });
  if (!resp.ok) {
    throw await parseErrorResponse(resp);
  }
  return params.format && params.format !== "json" ? resp.text() : resp.json();
}

// Stream `POST /api/v1/trace/stream` SSE frames (`progress`, `result`, `error`) with AbortController support.
export async function streamTrace(body, { onProgress, signal } = {}) {
  const resp = await fetch("/api/v1/trace/stream", {
    method: "POST",
    headers: authHeaders({ "Content-Type": "application/json" }),
    body: JSON.stringify(body),
    signal,
    cache: "no-store",
  });
  if (!resp.ok) {
    throw await parseErrorResponse(resp);
  }
  if (!resp.body) {
    throw new Error("Streaming response body unavailable in this browser");
  }

  const reader = resp.body.getReader();
  const decoder = new TextDecoder("utf-8");
  let buffer = "";
  let finalResult = null;
  let streamError = null;

  const processBlock = (block) => {
    let eventName = "message";
    const dataLines = [];
    for (const rawLine of block.split(/\r?\n/)) {
      if (!rawLine || rawLine.startsWith(":")) continue;
      const idx = rawLine.indexOf(":");
      const field = idx === -1 ? rawLine : rawLine.slice(0, idx);
      let val = idx === -1 ? "" : rawLine.slice(idx + 1);
      if (val.startsWith(" ")) val = val.slice(1);
      if (field === "event") eventName = val;
      else if (field === "data") dataLines.push(val);
    }
    if (dataLines.length === 0) return;
    const payload = dataLines.join("\n");
    if (eventName === "progress") {
      try {
        if (onProgress) onProgress(JSON.parse(payload));
      } catch {
        // Ignore malformed progress heartbeat.
      }
    } else if (eventName === "result") {
      finalResult = body.format && body.format !== "json" ? payload : JSON.parse(payload);
    } else if (eventName === "error") {
      try {
        const env = JSON.parse(payload);
        streamError = new Error(env?.error?.message || "Trace stream error");
        streamError.code = env?.error?.code || "trace_error";
      } catch {
        streamError = new Error(payload || "Trace stream error");
      }
    }
  };

  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      buffer += decoder.decode(value, { stream: true });
      let sepIdx;
      while ((sepIdx = buffer.search(/\r?\n\r?\n/)) !== -1) {
        const sepMatch = buffer.slice(sepIdx).match(/^\r?\n\r?\n/);
        const sepLen = sepMatch ? sepMatch[0].length : 2;
        const block = buffer.slice(0, sepIdx);
        buffer = buffer.slice(sepIdx + sepLen);
        processBlock(block);
      }
    }
    buffer += decoder.decode();
    if (buffer.trim()) {
      processBlock(buffer);
    }
  } catch (err) {
    await reader.cancel().catch(() => {});
    throw err;
  } finally {
    reader.releaseLock();
  }

  if (streamError) throw streamError;
  if (finalResult == null) throw new Error("Trace stream ended without a result");
  return finalResult;
}

// --- Safe DOM & SVG Builders (zero raw innerHTML) ---

const SVG_NS = "http://www.w3.org/2000/svg";

export function clearEl(node) {
  while (node.firstChild) {
    node.removeChild(node.firstChild);
  }
}

export function el(tag, attrs = {}, children = []) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (v == null || v === false) continue;
    if (k === "class") node.className = v;
    else if (k === "text") node.textContent = String(v);
    else if (k.startsWith("on") && typeof v === "function") {
      node.addEventListener(k.slice(2).toLowerCase(), v);
    } else {
      node.setAttribute(k, String(v));
    }
  }
  for (const child of Array.isArray(children) ? children : [children]) {
    if (child == null || child === false) continue;
    if (typeof child === "string" || typeof child === "number") {
      node.appendChild(document.createTextNode(String(child)));
    } else {
      node.appendChild(child);
    }
  }
  return node;
}

export function svgEl(tag, attrs = {}, children = []) {
  const node = document.createElementNS(SVG_NS, tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (v == null || v === false) continue;
    if (k === "text") node.textContent = String(v);
    else if (k.startsWith("on") && typeof v === "function") {
      node.addEventListener(k.slice(2).toLowerCase(), v);
    } else {
      node.setAttribute(k, String(v));
    }
  }
  for (const child of Array.isArray(children) ? children : [children]) {
    if (child == null || child === false) continue;
    if (typeof child === "string" || typeof child === "number") {
      node.appendChild(document.createTextNode(String(child)));
    } else {
      node.appendChild(child);
    }
  }
  return node;
}

export function fmtSats(sats) {
  if (sats == null || Number.isNaN(Number(sats))) return "—";
  return `${Number(sats).toLocaleString("en-US")} sats`;
}

export function fmtBtcShort(sats) {
  if (sats == null) return "—";
  const n = Number(sats);
  if (n >= 100_000_000) return `${(n / 100_000_000).toFixed(4)} BTC`;
  if (n >= 1_000_000) return `${(n / 1_000_000).toFixed(2)}M sats`;
  return `${n.toLocaleString("en-US")} sats`;
}

export function shortTxid(txid, len = 12) {
  if (!txid) return "";
  return txid.length > len ? `${txid.slice(0, len)}…` : txid;
}

export function verdictMeta(level) {
  switch (level) {
    case "high_exposure":
      return { label: "High Exposure", badge: "badge-high", card: "lvl-high", stripe: "var(--crimson)" };
    case "elevated_exposure":
      return { label: "Elevated Exposure", badge: "badge-caution", card: "lvl-elevated", stripe: "var(--ochre)" };
    case "strong_ambiguity":
      return { label: "Strong Ambiguity", badge: "badge-strong", card: "lvl-strong", stripe: "var(--sage)" };
    case "moderate_exposure":
      return { label: "Moderate Exposure", badge: "", card: "", stripe: "var(--border-strong)" };
    default:
      return { label: "Incomplete", badge: "", card: "", stripe: "var(--border-strong)" };
  }
}

export function confidenceBadgeClass(conf) {
  switch (conf) {
    case "deterministic":
      return "badge-high";
    case "high":
    case "medium":
      return "badge-caution";
    default:
      return "";
  }
}

export function downloadText(filename, content, mime = "text/plain;charset=utf-8") {
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export function showToast(message, variant = "info") {
  const stack = document.getElementById("toast-stack");
  if (!stack) return;
  const toast = el("div", { class: `toast ${variant}` }, [
    el("span", { text: message }),
    el("button", {
      type: "button",
      class: "btn btn-ghost btn-xs",
      text: "✕",
      onClick: () => toast.remove(),
    }),
  ]);
  stack.appendChild(toast);
  setTimeout(() => {
    if (toast.parentNode) toast.remove();
  }, 6500);
}
