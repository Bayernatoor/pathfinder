//! `pathfinder-wasm`: zero-network WebAssembly bridge for Pathfinder.
//!
//! Exposes `pathfinder-core` (three-layer privacy audit, exact integer Boltzmann engine,
//! offline BIP-174 PSBT pre-flight checker, BIP-329 Privacy Islands & consolidation
//! planner) and `pathfinder-graph` (offline multi-hop UTXO bundle tracing, peel-chain
//! collapse, and CSV/DOT/Mermaid exporters) to browser JavaScript/TypeScript and
//! Rust/Leptos WASM frontends with `#![forbid(unsafe_code)]`, zero network access,
//! zero wall-clock dependencies, and strict browser-safe compute/size limits.

#![forbid(unsafe_code)]
#![cfg_attr(test, allow(clippy::expect_used, clippy::unwrap_used, clippy::panic))]

pub mod api;
pub mod bindings;

pub use api::{
    MAX_BIP329_RECORDS, MAX_BUNDLE_TXS, MAX_CONSOLIDATION_INPUTS, MAX_EXPORT_IO, MAX_INPUT_BYTES,
    MAX_OPTIONS_BYTES, MAX_SEED_BYTES, MAX_TX_IO_TOTAL, MAX_TX_WEIGHT_WU, MAX_WALLET_UTXOS,
    MAX_WASM_BOLTZMANN_STEPS, MAX_WASM_BOLTZMANN_TXOS, MAX_WASM_HUB_FANOUT,
    MAX_WASM_TRACE_BOLTZMANN_STEPS, MAX_WASM_TRACE_BOLTZMANN_TXOS, MAX_WASM_TRACE_DEPTH,
    MAX_WASM_TRACE_EDGES, MAX_WASM_TRACE_NODES, WasmAuditOptions, WasmConsolidationInput,
    WasmError, WasmTraceOptions, WasmVersionInfo,
};
pub use bindings::{
    audit_psbt_bytes, audit_psbt_str, audit_resolved_tx, audit_tx_hex, build_privacy_islands,
    collapse_trace, export_audit_csv, export_audit_dot, export_trace_csv, export_trace_dot,
    export_trace_mermaid, parse_bip329, simulate_consolidation, trace_bundle, version_info,
};
