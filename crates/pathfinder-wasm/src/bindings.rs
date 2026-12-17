//! JavaScript / TypeScript `wasm-bindgen` entry points delegating directly to [`crate::api`].
//!
//! Every exported function returns `Result<String, JsError>` so JavaScript callers receive
//! standard `Error` exceptions with descriptive messages rather than raw WASM traps.
//!
//! **Target note:** These `#[wasm_bindgen]` wrappers are intended for `wasm32-unknown-unknown`
//! callers (`JsError::new` panics if invoked at runtime on native targets). Native Rust
//! embedders and tests should call [`crate::api`] directly.

use wasm_bindgen::prelude::*;

use crate::api::{self, WasmError};

fn to_js_err(err: WasmError) -> JsError {
    JsError::new(&err.to_string())
}

/// Return module version, schema version, and safety limits as JSON.
#[wasm_bindgen]
pub fn version_info() -> Result<String, JsError> {
    api::version_info_json().map_err(to_js_err)
}

/// Audit raw consensus transaction hex completely offline (`AuditReport` JSON).
#[wasm_bindgen]
pub fn audit_tx_hex(
    raw_hex: &str,
    prevouts_json: Option<String>,
    options_json: Option<String>,
) -> Result<String, JsError> {
    api::audit_tx_hex_json(raw_hex, prevouts_json.as_deref(), options_json.as_deref())
        .map_err(to_js_err)
}

/// Audit a verified `ResolvedTransaction` JSON payload completely offline (`AuditReport` JSON).
#[wasm_bindgen]
pub fn audit_resolved_tx(
    resolved_tx_json: &str,
    options_json: Option<String>,
) -> Result<String, JsError> {
    api::audit_resolved_tx_json(resolved_tx_json, options_json.as_deref()).map_err(to_js_err)
}

/// Audit a Base64 or hex BIP-174 PSBT string completely offline (`AuditReport` JSON).
#[wasm_bindgen]
pub fn audit_psbt_str(psbt_text: &str, options_json: Option<String>) -> Result<String, JsError> {
    api::audit_psbt_str_json(psbt_text, options_json.as_deref()).map_err(to_js_err)
}

/// Audit raw binary `.psbt` bytes completely offline (`AuditReport` JSON).
#[wasm_bindgen]
pub fn audit_psbt_bytes(
    psbt_bytes: &[u8],
    options_json: Option<String>,
) -> Result<String, JsError> {
    api::audit_psbt_bytes_json(psbt_bytes, options_json.as_deref()).map_err(to_js_err)
}

/// Export an `AuditReport` JSON string to RFC-4180 formula-safe CSV.
#[wasm_bindgen]
pub fn export_audit_csv(report_json: &str) -> Result<String, JsError> {
    api::export_audit_csv(report_json).map_err(to_js_err)
}

/// Export an `AuditReport` JSON string to exact-integer Graphviz DOT.
#[wasm_bindgen]
pub fn export_audit_dot(report_json: &str) -> Result<String, JsError> {
    api::export_audit_dot(report_json).map_err(to_js_err)
}

/// Parse a BIP-329 JSONL wallet label document completely offline (`Vec<Bip329Record>` JSON).
#[wasm_bindgen]
pub fn parse_bip329(jsonl: &str) -> Result<String, JsError> {
    api::parse_bip329_json(jsonl).map_err(to_js_err)
}

/// Discover on-chain Privacy Islands from local `Vec<WalletUtxo>` JSON and optional BIP-329 JSONL.
#[wasm_bindgen]
pub fn build_privacy_islands(
    utxos_json: &str,
    bip329_jsonl: Option<String>,
) -> Result<String, JsError> {
    api::build_privacy_islands_json(utxos_json, bip329_jsonl.as_deref()).map_err(to_js_err)
}

/// Simulate a UTXO consolidation completely offline (`ConsolidationPlan` JSON).
#[wasm_bindgen]
pub fn simulate_consolidation(
    request_json: &str,
    bip329_jsonl: Option<String>,
) -> Result<String, JsError> {
    api::simulate_consolidation_json(request_json, bip329_jsonl.as_deref()).map_err(to_js_err)
}

/// Run a bounded multi-hop UTXO trace on an offline `Vec<ResolvedTransaction>` JSON bundle (`TraceGraph` JSON).
#[wasm_bindgen]
pub fn trace_bundle(
    bundle_json: &str,
    seed: &str,
    options_json: Option<String>,
    bip329_jsonl: Option<String>,
) -> Result<String, JsError> {
    api::trace_bundle_json(
        bundle_json,
        seed,
        options_json.as_deref(),
        bip329_jsonl.as_deref(),
    )
    .map_err(to_js_err)
}

/// Summarize linear peel chains in a `TraceGraph` JSON into a `CollapsedGraph` JSON.
#[wasm_bindgen]
pub fn collapse_trace(trace_graph_json: &str) -> Result<String, JsError> {
    api::collapse_trace_json(trace_graph_json).map_err(to_js_err)
}

/// Export a `TraceGraph` JSON as RFC-4180 formula-safe directed edges CSV.
#[wasm_bindgen]
pub fn export_trace_csv(trace_graph_json: &str) -> Result<String, JsError> {
    api::export_trace_csv(trace_graph_json).map_err(to_js_err)
}

/// Export a `TraceGraph` JSON as a collision-free Graphviz DOT diagram.
#[wasm_bindgen]
pub fn export_trace_dot(trace_graph_json: &str, collapsed: bool) -> Result<String, JsError> {
    api::export_trace_dot(trace_graph_json, collapsed).map_err(to_js_err)
}

/// Export a `TraceGraph` JSON as a directive-safe Mermaid `flowchart LR` diagram.
#[wasm_bindgen]
pub fn export_trace_mermaid(trace_graph_json: &str, collapsed: bool) -> Result<String, JsError> {
    api::export_trace_mermaid(trace_graph_json, collapsed).map_err(to_js_err)
}
