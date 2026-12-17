//! Pure-Rust offline API powering [`crate`] on both native hosts and `wasm32-unknown-unknown`.
//!
//! All parsing, consensus integrity verification, DoS size/count/compute capping, Boltzmann
//! auditing, BIP-174 PSBT inspection, BIP-329 consolidation planning, offline bundle tracing,
//! and deterministic exporting live here so the entire bridge surface is exhaustively testable
//! via `cargo test` on native hosts while compiling cleanly to `wasm32-unknown-unknown`.

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::pin::pin;
use std::str::FromStr;
use std::task::{Context, Poll, Waker};

use bitcoin::consensus::encode::deserialize_hex;
use bitcoin::{Amount, Network, OutPoint, Transaction, TxOut, Txid};
use pathfinder_core::export::{
    audit_findings_to_csv, audit_report_to_dot, audit_report_to_json, consolidation_plan_to_json,
};
use pathfinder_core::{
    AuditOptions, AuditReport, Bip329LabelStore, BoltzmannConfig, ConsolidationRequest,
    PlannerError, PsbtAuditError, ResolvedTransaction, SCHEMA_VERSION, ScriptClass, TxStatus,
    WalletUtxo, apply_bip329_records, audit_psbt_with_tip, audit_transaction_with_options,
    build_privacy_islands, parse_bip329_jsonl, parse_psbt, parse_psbt_bytes,
    simulate_consolidation,
};
use pathfinder_graph::{
    ClusterMode, DotExportOptions, FollowPolicy, InMemoryDataSource, MermaidExportOptions,
    TraceConfig, TraceDirection, TraceError, TraceGraph, TraceSeed, build_collapsed_graph,
    collapsed_graph_to_json, trace, trace_edges_to_csv, trace_graph_to_dot, trace_graph_to_json,
    trace_graph_to_mermaid,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Hard cap on any single string or byte payload passed across the WASM boundary (16 MiB).
pub const MAX_INPUT_BYTES: usize = 16 * 1024 * 1024;

/// Hard cap on JSON options payloads passed to WASM functions (64 KiB).
pub const MAX_OPTIONS_BYTES: usize = 64 * 1024;

/// Hard cap on trace seed string length (`<64-hex-txid>:<u32-vout>`).
pub const MAX_SEED_BYTES: usize = 128;

/// Maximum number of transactions accepted in a single offline trace bundle.
pub const MAX_BUNDLE_TXS: usize = 2_000;

/// Maximum consensus block weight allowed for a single offline transaction (4,000,000 WU).
pub const MAX_TX_WEIGHT_WU: u64 = 4_000_000;

/// Maximum combined inputs + outputs allowed for a single offline transaction.
pub const MAX_TX_IO_TOTAL: usize = 10_000;

/// Maximum input or output count allowed when exporting a deserialized `AuditReport` to DOT.
pub const MAX_EXPORT_IO: usize = 10_000;

/// Maximum non-empty BIP-329 JSONL lines accepted in one browser call.
pub const MAX_BIP329_RECORDS: usize = 50_000;

/// Maximum `WalletUtxo` inventory items accepted in one browser planner call.
pub const MAX_WALLET_UTXOS: usize = 10_000;

/// Maximum UTXOs selected in a single simulated consolidation transaction.
pub const MAX_CONSOLIDATION_INPUTS: usize = 2_000;

/// Hard upper bound on `TraceConfig::max_depth` for browser execution.
pub const MAX_WASM_TRACE_DEPTH: usize = 20;

/// Hard upper bound on `TraceConfig::max_nodes` for browser execution.
pub const MAX_WASM_TRACE_NODES: usize = 1_000;

/// Hard upper bound on `TraceConfig::max_edges` for browser execution.
pub const MAX_WASM_TRACE_EDGES: usize = 5_000;

/// Hard upper bound on `TraceConfig::max_hub_fanout` for browser execution.
pub const MAX_WASM_HUB_FANOUT: usize = 500;

/// Hard upper bound on `BoltzmannConfig::max_txos` for single-transaction audits.
pub const MAX_WASM_BOLTZMANN_TXOS: usize = 16;

/// Hard upper bound on `BoltzmannConfig::max_steps` for single-transaction audits.
pub const MAX_WASM_BOLTZMANN_STEPS: u64 = 250_000;

/// Stricter per-node `BoltzmannConfig::max_txos` ceiling during multi-hop bundle traces.
pub const MAX_WASM_TRACE_BOLTZMANN_TXOS: usize = 12;

/// Stricter per-node `BoltzmannConfig::max_steps` ceiling during multi-hop bundle traces.
pub const MAX_WASM_TRACE_BOLTZMANN_STEPS: u64 = 50_000;

/// Errors returned by [`crate::api`] operations before JS boundary conversion.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum WasmError {
    /// Input string or binary payload exceeded its byte ceiling.
    #[error("input size ({actual} bytes) exceeds maximum allowed ({max} bytes)")]
    InputTooLarge {
        /// Observed byte length.
        actual: usize,
        /// Hard byte ceiling.
        max: usize,
    },
    /// Supplied option value, count, or parameter was invalid or exceeded browser safety limits.
    #[error("invalid input: {0}")]
    InvalidInput(String),
    /// Supplied Bitcoin network string was not recognized.
    #[error(
        "unsupported Bitcoin network '{0}' (expected mainnet, signet, testnet, testnet4, or regtest)"
    )]
    InvalidNetwork(String),
    /// Supplied trace seed string was neither `<txid>` nor `<txid>:<vout>`.
    #[error("invalid trace seed: {0}")]
    InvalidSeed(String),
    /// Consensus hex, JSON, or UTF-8 decoding failed.
    #[error("decode error: {0}")]
    Decode(String),
    /// Offline `ResolvedTransaction`, bundle, or prevout metadata failed consensus integrity checks.
    #[error("integrity error: {0}")]
    Integrity(String),
    /// BIP-174 PSBT parsing or auditing failed.
    #[error(transparent)]
    Psbt(#[from] PsbtAuditError),
    /// BIP-329 parsing or consolidation simulation failed.
    #[error(transparent)]
    Planner(#[from] PlannerError),
    /// Offline UTXO graph trace failed.
    #[error(transparent)]
    Trace(#[from] TraceError),
    /// JSON serialization failed.
    #[error("serialization error: {0}")]
    Serialize(String),
    /// Unexpected internal failure (for example, an in-memory future yielding `Pending`).
    #[error("internal error: {0}")]
    Internal(String),
}

/// Runtime metadata describing the loaded `pathfinder-wasm` module.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WasmVersionInfo {
    /// Crate semantic version.
    pub crate_version: String,
    /// Pathfinder JSON schema version (`pathfinder_core::SCHEMA_VERSION`).
    pub schema_version: u32,
    /// Compilation target architecture (for example, `"wasm32"` or `"x86_64"`).
    pub target_arch: String,
    /// Always `true`: `pathfinder-wasm` performs zero network I/O.
    pub offline_only: bool,
    /// Maximum single input payload size in bytes.
    pub max_input_bytes: usize,
    /// Maximum transactions allowed in one offline trace bundle.
    pub max_bundle_txs: usize,
}

/// Optional JSON configuration for transaction and PSBT audits.
///
/// Unknown fields are rejected so typos or camelCase keys are never silently ignored.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct WasmAuditOptions {
    /// Bitcoin network (`"mainnet"`, `"bitcoin"`, `"signet"`, `"testnet"`, `"testnet4"`, or `"regtest"`).
    pub network: Option<String>,
    /// Use tighter SSR-safe Boltzmann bounds (further capped at [`MAX_WASM_BOLTZMANN_STEPS`]).
    pub ssr_bounds: bool,
    /// Optional chain tip height for relative `nLockTime` anti-fee-sniping checks on both
    /// raw transactions and PSBTs.
    pub tip_height: Option<u32>,
    /// Optional block height when auditing raw hex of an already-confirmed transaction
    /// (omit for unconfirmed/mempool raw hex).
    pub confirmed_height: Option<u32>,
    /// Optional override for `BoltzmannConfig::max_txos`; values outside `1..=MAX_WASM_BOLTZMANN_TXOS` are rejected.
    pub max_boltzmann_txos: Option<usize>,
    /// Optional override for `BoltzmannConfig::max_steps`; values outside `1..=MAX_WASM_BOLTZMANN_STEPS` are rejected.
    pub max_boltzmann_steps: Option<u64>,
}

/// Optional JSON configuration for offline UTXO bundle tracing.
///
/// Unknown fields are rejected so typos or camelCase keys are never silently ignored.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct WasmTraceOptions {
    /// Optional expected Bitcoin network (inferred from the bundle when omitted).
    pub network: Option<String>,
    /// Traversal direction (`"backward"`, `"forward"`, or `"bidirectional"`).
    pub direction: Option<TraceDirection>,
    /// Maximum hop depth; values above [`MAX_WASM_TRACE_DEPTH`] are rejected.
    pub max_depth: Option<usize>,
    /// Maximum visited transaction nodes; values outside `1..=MAX_WASM_TRACE_NODES` are rejected.
    pub max_nodes: Option<usize>,
    /// Maximum directed UTXO edges; values above [`MAX_WASM_TRACE_EDGES`] are rejected.
    pub max_edges: Option<usize>,
    /// Skip branches strictly below this satoshi threshold.
    pub min_value_sats: Option<u64>,
    /// Stop expanding through transactions with input or output count exceeding this cap;
    /// values outside `1..=MAX_WASM_HUB_FANOUT` are rejected.
    pub max_hub_fanout: Option<usize>,
    /// Stop expanding past equal-output CoinJoin transactions (default `true`).
    pub stop_at_coinjoin: Option<bool>,
    /// Branch expansion policy (`"all_branches"`, `"deterministic_only"`, `"likely_change_and_deterministic"`).
    pub follow_policy: Option<FollowPolicy>,
    /// Script clustering mode (`"cioh_only"` or `"cioh_and_high_confidence_change"`).
    pub cluster_mode: Option<ClusterMode>,
    /// Minimum linear chain length required to group a peel chain (must be at least `2`).
    pub min_peel_chain_len: Option<usize>,
    /// Run full three-layer audits on every visited node (default `true`).
    pub audit_nodes: Option<bool>,
    /// Use tighter SSR-safe Boltzmann bounds per visited transaction.
    pub ssr_bounds: bool,
    /// Optional synthetic tip height for the in-memory bundle source (inferred from max confirmed
    /// block height in the bundle when omitted).
    pub tip_height: Option<u32>,
}

/// JSON request payload for [`simulate_consolidation_json`].
///
/// Unknown fields are rejected so typos or camelCase keys are never silently ignored.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WasmConsolidationInput {
    /// Full local wallet UTXO inventory (capped at [`MAX_WALLET_UTXOS`]).
    pub utxos: Vec<WalletUtxo>,
    /// Outpoints (`txid:vout`) selected for simulated consolidation (capped at [`MAX_CONSOLIDATION_INPUTS`]).
    pub selected_outpoints: Vec<OutPoint>,
    /// Current fee rate in sat/vB.
    pub target_fee_rate_sat_vb: f64,
    /// Expected future high-fee rate in sat/vB.
    pub future_fee_rate_sat_vb: f64,
    /// Destination script class (defaults to `P2wpkh`).
    #[serde(default = "default_dest_script")]
    pub destination_script_class: ScriptClass,
    /// Bitcoin network string (defaults to `"mainnet"`).
    #[serde(default)]
    pub network: Option<String>,
    /// Use tighter SSR-safe Boltzmann bounds when auditing the simulated consolidation tx.
    #[serde(default)]
    pub ssr_bounds: bool,
}

const fn default_dest_script() -> ScriptClass {
    ScriptClass::P2wpkh
}

/// Return structured module metadata as pretty-printed JSON.
pub fn version_info_json() -> Result<String, WasmError> {
    let info = WasmVersionInfo {
        crate_version: env!("CARGO_PKG_VERSION").to_string(),
        schema_version: SCHEMA_VERSION,
        target_arch: std::env::consts::ARCH.to_string(),
        offline_only: true,
        max_input_bytes: MAX_INPUT_BYTES,
        max_bundle_txs: MAX_BUNDLE_TXS,
    };
    serde_json::to_string_pretty(&info).map_err(|e| WasmError::Serialize(e.to_string()))
}

/// Audit a raw consensus-serialized Bitcoin transaction hex string completely offline.
///
/// Raw hex without `options.confirmed_height` is audited with unconfirmed mempool status; pass
/// `options.confirmed_height` (or use [`audit_resolved_tx_json`]) when auditing historical
/// confirmed transactions so relative `nLockTime` checks evaluate against confirmation height.
pub fn audit_tx_hex_json(
    raw_hex: &str,
    prevouts_json: Option<&str>,
    options_json: Option<&str>,
) -> Result<String, WasmError> {
    check_size(raw_hex.len(), MAX_INPUT_BYTES)?;
    if let Some(prev) = prevouts_json {
        check_size(prev.len(), MAX_INPUT_BYTES)?;
    }
    let opts = parse_optional_json::<WasmAuditOptions>(options_json)?;
    let network = parse_optional_network(opts.network.as_deref())?.unwrap_or(Network::Bitcoin);
    let boltzmann = build_boltzmann_config(&opts)?;

    let cleaned_hex: String = strip_bom_and_trim(raw_hex)
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    if cleaned_hex.is_empty() {
        return Err(WasmError::InvalidInput(
            "raw transaction hex cannot be empty".to_string(),
        ));
    }

    let tx: Transaction = deserialize_hex(&cleaned_hex)
        .map_err(|e| WasmError::Decode(format!("invalid raw transaction hex: {e}")))?;

    let prevouts = match prevouts_json
        .map(strip_bom_and_trim)
        .filter(|s| !s.is_empty())
    {
        Some(json_str) => {
            let list: Vec<Option<TxOut>> = serde_json::from_str(json_str)
                .map_err(|e| WasmError::Decode(format!("invalid prevouts JSON: {e}")))?;
            if list.len() != tx.input.len() {
                return Err(WasmError::Integrity(format!(
                    "prevouts count ({}) does not match transaction input count ({})",
                    list.len(),
                    tx.input.len()
                )));
            }
            list
        }
        None => vec![None; tx.input.len()],
    };

    let status = match opts.confirmed_height {
        Some(block_height) => TxStatus::Confirmed {
            block_height,
            block_time: 0,
            block_hash: None,
            confirmations: None,
        },
        None => TxStatus::Mempool { first_seen: None },
    };

    let rtx = ResolvedTransaction::from_tx_and_prevouts(tx, prevouts, status, network);
    validate_resolved_tx(&rtx, Some(network))?;

    let mut audit_opts = AuditOptions::default();
    audit_opts.tip_height = opts.tip_height;
    let report = audit_transaction_with_options(&rtx, &boltzmann, &audit_opts);
    audit_report_to_json(&report).map_err(|e| WasmError::Serialize(e.to_string()))
}

/// Audit a pre-resolved [`ResolvedTransaction`] JSON payload completely offline.
///
/// Verifies consensus `txid`, block weight, input/output counts, duplicate outpoints,
/// derived input metadata (`sequence`, `witness_items`, `witness_bytes`, `script_sig_len`),
/// satoshi bounds, fee non-negativity, and network parity before auditing.
pub fn audit_resolved_tx_json(
    resolved_tx_json: &str,
    options_json: Option<&str>,
) -> Result<String, WasmError> {
    check_size(resolved_tx_json.len(), MAX_INPUT_BYTES)?;
    let opts = parse_optional_json::<WasmAuditOptions>(options_json)?;
    let expected_net = parse_optional_network(opts.network.as_deref())?;
    let boltzmann = build_boltzmann_config(&opts)?;

    let cleaned = strip_bom_and_trim(resolved_tx_json);
    let rtx: ResolvedTransaction = serde_json::from_str(cleaned)
        .map_err(|e| WasmError::Decode(format!("invalid ResolvedTransaction JSON: {e}")))?;

    validate_resolved_tx(&rtx, expected_net)?;

    let mut audit_opts = AuditOptions::default();
    audit_opts.tip_height = opts.tip_height;
    let report = audit_transaction_with_options(&rtx, &boltzmann, &audit_opts);
    audit_report_to_json(&report).map_err(|e| WasmError::Serialize(e.to_string()))
}

/// Audit an unsigned or partially-signed BIP-174 PSBT string (Base64 or hex) completely offline.
pub fn audit_psbt_str_json(
    psbt_text: &str,
    options_json: Option<&str>,
) -> Result<String, WasmError> {
    check_size(psbt_text.len(), MAX_INPUT_BYTES)?;
    let opts = parse_optional_json::<WasmAuditOptions>(options_json)?;
    let network = parse_optional_network(opts.network.as_deref())?.unwrap_or(Network::Bitcoin);
    let boltzmann = build_boltzmann_config(&opts)?;

    let cleaned = strip_bom_and_trim(psbt_text);
    let psbt = parse_psbt(cleaned)?;
    let report = audit_psbt_with_tip(&psbt, network, &boltzmann, opts.tip_height)?;
    audit_report_to_json(&report).map_err(|e| WasmError::Serialize(e.to_string()))
}

/// Audit raw binary BIP-174 `.psbt` bytes (`psbt\xff` magic) completely offline.
pub fn audit_psbt_bytes_json(
    psbt_bytes: &[u8],
    options_json: Option<&str>,
) -> Result<String, WasmError> {
    check_size(psbt_bytes.len(), MAX_INPUT_BYTES)?;
    let opts = parse_optional_json::<WasmAuditOptions>(options_json)?;
    let network = parse_optional_network(opts.network.as_deref())?.unwrap_or(Network::Bitcoin);
    let boltzmann = build_boltzmann_config(&opts)?;

    let psbt = parse_psbt_bytes(psbt_bytes)?;
    let report = audit_psbt_with_tip(&psbt, network, &boltzmann, opts.tip_height)?;
    audit_report_to_json(&report).map_err(|e| WasmError::Serialize(e.to_string()))
}

/// Export a serialized [`AuditReport`] JSON string as RFC-4180 formula-safe CSV.
pub fn export_audit_csv(report_json: &str) -> Result<String, WasmError> {
    check_size(report_json.len(), MAX_INPUT_BYTES)?;
    let report: AuditReport = serde_json::from_str(strip_bom_and_trim(report_json))
        .map_err(|e| WasmError::Decode(format!("invalid AuditReport JSON: {e}")))?;
    Ok(audit_findings_to_csv(&report))
}

/// Export a serialized [`AuditReport`] JSON string as an exact-integer Graphviz DOT graph.
pub fn export_audit_dot(report_json: &str) -> Result<String, WasmError> {
    check_size(report_json.len(), MAX_INPUT_BYTES)?;
    let report: AuditReport = serde_json::from_str(strip_bom_and_trim(report_json))
        .map_err(|e| WasmError::Decode(format!("invalid AuditReport JSON: {e}")))?;
    if report.metadata.input_count > MAX_EXPORT_IO || report.metadata.output_count > MAX_EXPORT_IO {
        return Err(WasmError::InvalidInput(format!(
            "AuditReport input/output counts ({}/{}) exceed DOT export cap ({MAX_EXPORT_IO})",
            report.metadata.input_count, report.metadata.output_count
        )));
    }
    Ok(audit_report_to_dot(&report))
}

/// Parse a BIP-329 JSONL document completely offline and return structured JSON records.
pub fn parse_bip329_json(jsonl: &str) -> Result<String, WasmError> {
    let records = parse_bounded_bip329(jsonl)?;
    serde_json::to_string_pretty(&records).map_err(|e| WasmError::Serialize(e.to_string()))
}

/// Discover on-chain Privacy Islands from a local `Vec<WalletUtxo>` JSON inventory and
/// optional BIP-329 JSONL label file.
pub fn build_privacy_islands_json(
    utxos_json: &str,
    bip329_jsonl: Option<&str>,
) -> Result<String, WasmError> {
    check_size(utxos_json.len(), MAX_INPUT_BYTES)?;
    let bip329_records = match bip329_jsonl {
        Some(raw) => {
            check_size(raw.len(), MAX_INPUT_BYTES)?;
            let cleaned = strip_bom_and_trim(raw);
            if cleaned.is_empty() {
                None
            } else {
                Some(parse_bounded_bip329(cleaned)?)
            }
        }
        None => None,
    };

    let mut utxos: Vec<WalletUtxo> = serde_json::from_str(strip_bom_and_trim(utxos_json))
        .map_err(|e| WasmError::Decode(format!("invalid WalletUtxo array JSON: {e}")))?;
    if utxos.len() > MAX_WALLET_UTXOS {
        return Err(WasmError::InvalidInput(format!(
            "UTXO inventory contains {} entries, exceeding maximum ({MAX_WALLET_UTXOS})",
            utxos.len()
        )));
    }

    if let Some(records) = bip329_records {
        apply_bip329_records(&mut utxos, &records);
    }

    let islands = build_privacy_islands(&utxos);
    serde_json::to_string_pretty(&islands).map_err(|e| WasmError::Serialize(e.to_string()))
}

/// Simulate a UTXO consolidation completely offline and return a [`pathfinder_core::ConsolidationPlan`] JSON.
pub fn simulate_consolidation_json(
    input_json: &str,
    bip329_jsonl: Option<&str>,
) -> Result<String, WasmError> {
    check_size(input_json.len(), MAX_INPUT_BYTES)?;
    let bip329_records = match bip329_jsonl {
        Some(raw) => {
            check_size(raw.len(), MAX_INPUT_BYTES)?;
            let cleaned = strip_bom_and_trim(raw);
            if cleaned.is_empty() {
                None
            } else {
                Some(parse_bounded_bip329(cleaned)?)
            }
        }
        None => None,
    };

    let mut input: WasmConsolidationInput = serde_json::from_str(strip_bom_and_trim(input_json))
        .map_err(|e| WasmError::Decode(format!("invalid consolidation request JSON: {e}")))?;
    if input.utxos.len() > MAX_WALLET_UTXOS {
        return Err(WasmError::InvalidInput(format!(
            "UTXO inventory contains {} entries, exceeding maximum ({MAX_WALLET_UTXOS})",
            input.utxos.len()
        )));
    }
    if input.selected_outpoints.len() > MAX_CONSOLIDATION_INPUTS {
        return Err(WasmError::InvalidInput(format!(
            "selected_outpoints contains {} entries, exceeding maximum ({MAX_CONSOLIDATION_INPUTS})",
            input.selected_outpoints.len()
        )));
    }

    let network = parse_optional_network(input.network.as_deref())?.unwrap_or(Network::Bitcoin);

    if let Some(records) = bip329_records {
        apply_bip329_records(&mut input.utxos, &records);
    }

    let req = ConsolidationRequest {
        selected_outpoints: input.selected_outpoints,
        target_fee_rate_sat_vb: input.target_fee_rate_sat_vb,
        future_fee_rate_sat_vb: input.future_fee_rate_sat_vb,
        destination_script_class: input.destination_script_class,
        network,
    };
    let mut boltzmann = if input.ssr_bounds {
        BoltzmannConfig::ssr_safe()
    } else {
        BoltzmannConfig::cli_and_wasm()
    };
    boltzmann.max_txos = boltzmann.max_txos.min(MAX_WASM_BOLTZMANN_TXOS);
    boltzmann.max_steps = boltzmann.max_steps.min(MAX_WASM_BOLTZMANN_STEPS);

    let plan = simulate_consolidation(&input.utxos, &req, &boltzmann)?;
    consolidation_plan_to_json(&plan).map_err(|e| WasmError::Serialize(e.to_string()))
}

/// Run a bounded multi-hop UTXO trace against an offline `Vec<ResolvedTransaction>` JSON bundle.
///
/// Validates consensus integrity, rejects duplicate `txid`s and cross-transaction prevout
/// contradictions, enforces browser-safe compute and graph caps, optionally applies local
/// BIP-329 labels, and executes the pure in-memory tracer deterministically with zero network
/// or async runtime dependencies.
pub fn trace_bundle_json(
    bundle_json: &str,
    seed: &str,
    options_json: Option<&str>,
    bip329_jsonl: Option<&str>,
) -> Result<String, WasmError> {
    check_size(bundle_json.len(), MAX_INPUT_BYTES)?;
    check_size(seed.len(), MAX_SEED_BYTES)?;
    let label_store = match bip329_jsonl {
        Some(raw) => {
            check_size(raw.len(), MAX_INPUT_BYTES)?;
            let cleaned = strip_bom_and_trim(raw);
            if cleaned.is_empty() {
                None
            } else {
                let records = parse_bounded_bip329(cleaned)?;
                Some(Bip329LabelStore::from_records(&records))
            }
        }
        None => None,
    };

    let opts = parse_optional_json::<WasmTraceOptions>(options_json)?;
    let parsed_seed = parse_trace_seed(seed)?;
    let explicit_network = parse_optional_network(opts.network.as_deref())?;

    let txs: Vec<ResolvedTransaction> = serde_json::from_str(strip_bom_and_trim(bundle_json))
        .map_err(|e| WasmError::Decode(format!("invalid trace bundle JSON: {e}")))?;

    if txs.is_empty() {
        return Err(WasmError::InvalidInput(
            "trace bundle must contain at least one transaction".to_string(),
        ));
    }
    if txs.len() > MAX_BUNDLE_TXS {
        return Err(WasmError::InvalidInput(format!(
            "trace bundle contains {} transactions, exceeding maximum ({MAX_BUNDLE_TXS})",
            txs.len()
        )));
    }

    let network = explicit_network.unwrap_or(txs[0].network);
    validate_bundle(&txs, network)?;

    let tip_height = opts.tip_height.or_else(|| {
        txs.iter()
            .filter_map(|t| match t.status {
                TxStatus::Confirmed { block_height, .. } => Some(block_height),
                _ => None,
            })
            .max()
    });

    let config = build_trace_config(&opts)?;
    let source = InMemoryDataSource::from_transactions(network, tip_height, txs);
    let labels_ref: Option<&dyn pathfinder_core::LabelProvider> = label_store
        .as_ref()
        .map(|s| s as &dyn pathfinder_core::LabelProvider);

    let graph = poll_in_memory_future(trace(&source, labels_ref, parsed_seed, &config))??;
    trace_graph_to_json(&graph).map_err(|e| WasmError::Serialize(e.to_string()))
}

/// Collapse detected linear peel chains in a serialized [`TraceGraph`] JSON into a [`pathfinder_graph::CollapsedGraph`] JSON.
pub fn collapse_trace_json(trace_graph_json: &str) -> Result<String, WasmError> {
    check_size(trace_graph_json.len(), MAX_INPUT_BYTES)?;
    let graph: TraceGraph = serde_json::from_str(strip_bom_and_trim(trace_graph_json))
        .map_err(|e| WasmError::Decode(format!("invalid TraceGraph JSON: {e}")))?;
    let collapsed = build_collapsed_graph(&graph);
    collapsed_graph_to_json(&collapsed).map_err(|e| WasmError::Serialize(e.to_string()))
}

/// Export a serialized [`TraceGraph`] JSON as RFC-4180 formula-safe directed edges CSV.
pub fn export_trace_csv(trace_graph_json: &str) -> Result<String, WasmError> {
    check_size(trace_graph_json.len(), MAX_INPUT_BYTES)?;
    let graph: TraceGraph = serde_json::from_str(strip_bom_and_trim(trace_graph_json))
        .map_err(|e| WasmError::Decode(format!("invalid TraceGraph JSON: {e}")))?;
    Ok(trace_edges_to_csv(&graph))
}

/// Export a serialized [`TraceGraph`] JSON as a collision-free Graphviz DOT graph.
pub fn export_trace_dot(trace_graph_json: &str, collapsed: bool) -> Result<String, WasmError> {
    check_size(trace_graph_json.len(), MAX_INPUT_BYTES)?;
    let graph: TraceGraph = serde_json::from_str(strip_bom_and_trim(trace_graph_json))
        .map_err(|e| WasmError::Decode(format!("invalid TraceGraph JSON: {e}")))?;
    let opts = DotExportOptions {
        collapsed,
        ..Default::default()
    };
    Ok(trace_graph_to_dot(&graph, &opts))
}

/// Export a serialized [`TraceGraph`] JSON as a directive-safe Mermaid `flowchart LR` diagram.
pub fn export_trace_mermaid(trace_graph_json: &str, collapsed: bool) -> Result<String, WasmError> {
    check_size(trace_graph_json.len(), MAX_INPUT_BYTES)?;
    let graph: TraceGraph = serde_json::from_str(strip_bom_and_trim(trace_graph_json))
        .map_err(|e| WasmError::Decode(format!("invalid TraceGraph JSON: {e}")))?;
    let opts = MermaidExportOptions {
        collapsed,
        ..Default::default()
    };
    Ok(trace_graph_to_mermaid(&graph, &opts))
}

/// Parse a trace seed string (`<txid>` or `<txid>:<vout>`) into a [`TraceSeed`].
pub fn parse_trace_seed(raw: &str) -> Result<TraceSeed, WasmError> {
    check_size(raw.len(), MAX_SEED_BYTES)?;
    let trimmed = strip_bom_and_trim(raw);
    if trimmed.is_empty() {
        return Err(WasmError::InvalidSeed("seed cannot be empty".to_string()));
    }
    if let Some((tx_part, vout_part)) = trimmed.split_once(':') {
        let txid = Txid::from_str(tx_part).map_err(|e| {
            WasmError::InvalidSeed(format!("invalid txid '{}': {e}", truncate_display(tx_part)))
        })?;
        let vout = vout_part.parse::<u32>().map_err(|e| {
            WasmError::InvalidSeed(format!(
                "invalid vout '{}': {e}",
                truncate_display(vout_part)
            ))
        })?;
        Ok(TraceSeed::OutPoint {
            outpoint: OutPoint { txid, vout },
        })
    } else {
        let txid = Txid::from_str(trimmed).map_err(|e| {
            WasmError::InvalidSeed(format!("invalid txid '{}': {e}", truncate_display(trimmed)))
        })?;
        Ok(TraceSeed::Tx { txid })
    }
}

/// Parse an explicit Bitcoin network name (`mainnet`, `bitcoin`, `signet`, `testnet`, `testnet4`, `regtest`).
pub fn parse_network(raw: &str) -> Result<Network, WasmError> {
    let clean = strip_bom_and_trim(raw);
    match clean.to_ascii_lowercase().as_str() {
        "mainnet" | "bitcoin" | "main" => Ok(Network::Bitcoin),
        "signet" => Ok(Network::Signet),
        "testnet" | "testnet3" => Ok(Network::Testnet),
        "testnet4" => Ok(Network::Testnet4),
        "regtest" => Ok(Network::Regtest),
        _ => Err(WasmError::InvalidNetwork(truncate_display(clean))),
    }
}

fn parse_optional_network(raw: Option<&str>) -> Result<Option<Network>, WasmError> {
    match raw {
        None => Ok(None),
        Some(s) => Ok(Some(parse_network(s)?)),
    }
}

/// Validate consensus, size, value, and derived metadata alignment on a [`ResolvedTransaction`].
pub fn validate_resolved_tx(
    rtx: &ResolvedTransaction,
    expected_network: Option<Network>,
) -> Result<(), WasmError> {
    if let Some(net) = expected_network
        && rtx.network != net
    {
        return Err(WasmError::Integrity(format!(
            "transaction {} network {:?} does not match expected network {:?}",
            rtx.txid, rtx.network, net
        )));
    }
    if rtx.tx.input.is_empty() {
        return Err(WasmError::Integrity(format!(
            "transaction {} has zero inputs",
            rtx.txid
        )));
    }
    if rtx.tx.output.is_empty() {
        return Err(WasmError::Integrity(format!(
            "transaction {} has zero outputs",
            rtx.txid
        )));
    }
    if rtx.tx.weight().to_wu() > MAX_TX_WEIGHT_WU {
        return Err(WasmError::Integrity(format!(
            "transaction {} weight ({} WU) exceeds consensus block weight ({MAX_TX_WEIGHT_WU} WU)",
            rtx.txid,
            rtx.tx.weight().to_wu()
        )));
    }
    let io_total = rtx.tx.input.len().saturating_add(rtx.tx.output.len());
    if io_total > MAX_TX_IO_TOTAL {
        return Err(WasmError::Integrity(format!(
            "transaction {} input+output count ({io_total}) exceeds WASM limit ({MAX_TX_IO_TOTAL})",
            rtx.txid
        )));
    }

    let computed = rtx.tx.compute_txid();
    if computed != rtx.txid {
        return Err(WasmError::Integrity(format!(
            "declared txid {} does not match consensus txid {computed}",
            rtx.txid
        )));
    }
    if rtx.inputs.len() != rtx.tx.input.len() {
        return Err(WasmError::Integrity(format!(
            "transaction {} resolved input count ({}) does not match consensus input count ({})",
            rtx.txid,
            rtx.inputs.len(),
            rtx.tx.input.len()
        )));
    }

    let is_coinbase = rtx.tx.is_coinbase();
    let max_money = Amount::MAX_MONEY.to_sat();
    let mut seen_outpoints: BTreeSet<OutPoint> = BTreeSet::new();

    for (idx, (resolved, txin)) in rtx.inputs.iter().zip(rtx.tx.input.iter()).enumerate() {
        if resolved.outpoint != txin.previous_output {
            return Err(WasmError::Integrity(format!(
                "transaction {} input #{idx} outpoint {} does not match consensus previous_output {}",
                rtx.txid, resolved.outpoint, txin.previous_output
            )));
        }
        if resolved.sequence != txin.sequence {
            return Err(WasmError::Integrity(format!(
                "transaction {} input #{idx} sequence does not match consensus nSequence",
                rtx.txid
            )));
        }
        if resolved.witness_items != txin.witness.len() {
            return Err(WasmError::Integrity(format!(
                "transaction {} input #{idx} witness_items ({}) does not match consensus witness ({})",
                rtx.txid,
                resolved.witness_items,
                txin.witness.len()
            )));
        }
        let expected_witness_bytes: usize = txin.witness.iter().map(<[u8]>::len).sum();
        if resolved.witness_bytes != expected_witness_bytes {
            return Err(WasmError::Integrity(format!(
                "transaction {} input #{idx} witness_bytes ({}) does not match consensus witness ({expected_witness_bytes})",
                rtx.txid, resolved.witness_bytes
            )));
        }
        if resolved.script_sig_len != txin.script_sig.len() {
            return Err(WasmError::Integrity(format!(
                "transaction {} input #{idx} script_sig_len ({}) does not match consensus scriptSig ({})",
                rtx.txid,
                resolved.script_sig_len,
                txin.script_sig.len()
            )));
        }
        if is_coinbase {
            if resolved.prevout.is_some() || resolved.parent_output_count.is_some() {
                return Err(WasmError::Integrity(format!(
                    "coinbase transaction {} cannot carry prevout or parent_output_count metadata",
                    rtx.txid
                )));
            }
        } else {
            if !seen_outpoints.insert(txin.previous_output) {
                return Err(WasmError::Integrity(format!(
                    "transaction {} spends duplicate outpoint {}",
                    rtx.txid, txin.previous_output
                )));
            }
            if let Some(ref prevout) = resolved.prevout
                && prevout.value.to_sat() > max_money
            {
                return Err(WasmError::Integrity(format!(
                    "transaction {} input #{idx} prevout value exceeds MAX_MONEY",
                    rtx.txid
                )));
            }
        }
    }

    for (idx, txout) in rtx.tx.output.iter().enumerate() {
        if txout.value.to_sat() > max_money {
            return Err(WasmError::Integrity(format!(
                "transaction {} output #{idx} value exceeds MAX_MONEY",
                rtx.txid
            )));
        }
    }

    if !is_coinbase && rtx.has_all_prevouts() {
        let total_in = rtx.total_input_sats().ok_or_else(|| {
            WasmError::Integrity(format!(
                "transaction {} input satoshi sum overflowed u64",
                rtx.txid
            ))
        })?;
        let total_out = rtx.total_output_sats().ok_or_else(|| {
            WasmError::Integrity(format!(
                "transaction {} output satoshi sum overflowed u64",
                rtx.txid
            ))
        })?;
        if total_in > max_money || total_out > max_money {
            return Err(WasmError::Integrity(format!(
                "transaction {} satoshi sum exceeds MAX_MONEY",
                rtx.txid
            )));
        }
        if total_out > total_in {
            return Err(WasmError::Integrity(format!(
                "transaction {} outputs ({total_out} sats) exceed inputs ({total_in} sats): negative fee",
                rtx.txid
            )));
        }
    }

    Ok(())
}

/// Validate every transaction in a bundle, reject duplicate `txid`s, and verify cross-transaction
/// prevout and `parent_output_count` consistency wherever parent and child both appear in the bundle.
fn validate_bundle(txs: &[ResolvedTransaction], network: Network) -> Result<(), WasmError> {
    let mut by_txid: BTreeMap<Txid, &ResolvedTransaction> = BTreeMap::new();
    for rtx in txs {
        validate_resolved_tx(rtx, Some(network))?;
        if by_txid.insert(rtx.txid, rtx).is_some() {
            return Err(WasmError::Integrity(format!(
                "trace bundle contains duplicate transaction {}",
                rtx.txid
            )));
        }
    }

    for rtx in txs {
        if rtx.tx.is_coinbase() {
            continue;
        }
        for (vin, input) in rtx.inputs.iter().enumerate() {
            let Some(parent) = by_txid.get(&input.outpoint.txid) else {
                continue;
            };
            let vout_idx = input.outpoint.vout as usize;
            let Some(parent_out) = parent.tx.output.get(vout_idx) else {
                return Err(WasmError::Integrity(format!(
                    "transaction {} input #{vin} references out-of-bounds parent output {}:{}",
                    rtx.txid, input.outpoint.txid, input.outpoint.vout
                )));
            };
            if let Some(ref declared_prevout) = input.prevout
                && declared_prevout != parent_out
            {
                return Err(WasmError::Integrity(format!(
                    "transaction {} input #{vin} prevout contradicts parent transaction {} output #{}",
                    rtx.txid, parent.txid, input.outpoint.vout
                )));
            }
            if let Some(declared_count) = input.parent_output_count
                && declared_count != parent.tx.output.len()
            {
                return Err(WasmError::Integrity(format!(
                    "transaction {} input #{vin} parent_output_count ({declared_count}) contradicts parent {} output count ({})",
                    rtx.txid,
                    parent.txid,
                    parent.tx.output.len()
                )));
            }
        }
    }

    Ok(())
}

fn parse_bounded_bip329(jsonl: &str) -> Result<Vec<pathfinder_core::Bip329Record>, WasmError> {
    check_size(jsonl.len(), MAX_INPUT_BYTES)?;
    let clean = jsonl.strip_prefix('\u{FEFF}').unwrap_or(jsonl);
    let non_empty_lines = clean.lines().filter(|l| !l.trim().is_empty()).count();
    if non_empty_lines > MAX_BIP329_RECORDS {
        return Err(WasmError::InvalidInput(format!(
            "BIP-329 file contains {non_empty_lines} records, exceeding maximum ({MAX_BIP329_RECORDS})"
        )));
    }
    Ok(parse_bip329_jsonl(clean)?)
}

fn check_size(actual: usize, max: usize) -> Result<(), WasmError> {
    if actual > max {
        return Err(WasmError::InputTooLarge { actual, max });
    }
    Ok(())
}

fn strip_bom_and_trim(raw: &str) -> &str {
    raw.strip_prefix('\u{FEFF}').unwrap_or(raw).trim()
}

fn truncate_display(raw: &str) -> String {
    const MAX_CHARS: usize = 64;
    let mut chars = raw.chars();
    let prefix: String = chars.by_ref().take(MAX_CHARS).collect();
    if chars.next().is_some() {
        format!("{prefix}...")
    } else {
        prefix
    }
}

fn parse_optional_json<T: Default + for<'de> Deserialize<'de>>(
    raw: Option<&str>,
) -> Result<T, WasmError> {
    let Some(s) = raw else {
        return Ok(T::default());
    };
    check_size(s.len(), MAX_OPTIONS_BYTES)?;
    let cleaned = strip_bom_and_trim(s);
    if cleaned.is_empty() {
        return Ok(T::default());
    }
    serde_json::from_str(cleaned)
        .map_err(|e| WasmError::Decode(format!("invalid options JSON: {e}")))
}

fn build_boltzmann_config(opts: &WasmAuditOptions) -> Result<BoltzmannConfig, WasmError> {
    let mut cfg = if opts.ssr_bounds {
        BoltzmannConfig::ssr_safe()
    } else {
        BoltzmannConfig::cli_and_wasm()
    };
    // Always clamp defaults to browser-safe ceilings so omitting optional bounds cannot bypass caps.
    cfg.max_txos = cfg.max_txos.min(MAX_WASM_BOLTZMANN_TXOS);
    cfg.max_steps = cfg.max_steps.min(MAX_WASM_BOLTZMANN_STEPS);

    if let Some(max_txos) = opts.max_boltzmann_txos {
        if max_txos == 0 || max_txos > MAX_WASM_BOLTZMANN_TXOS {
            return Err(WasmError::InvalidInput(format!(
                "max_boltzmann_txos must be between 1 and {MAX_WASM_BOLTZMANN_TXOS}"
            )));
        }
        cfg.max_txos = max_txos;
    }
    if let Some(max_steps) = opts.max_boltzmann_steps {
        if max_steps == 0 || max_steps > MAX_WASM_BOLTZMANN_STEPS {
            return Err(WasmError::InvalidInput(format!(
                "max_boltzmann_steps must be between 1 and {MAX_WASM_BOLTZMANN_STEPS}"
            )));
        }
        cfg.max_steps = max_steps;
    }
    Ok(cfg)
}

fn build_trace_config(opts: &WasmTraceOptions) -> Result<TraceConfig, WasmError> {
    let mut cfg = TraceConfig::sovereign_default();
    cfg.boltzmann = if opts.ssr_bounds {
        BoltzmannConfig::ssr_safe()
    } else {
        BoltzmannConfig::cli_and_wasm()
    };
    // Enforce stricter per-node Boltzmann ceilings during multi-hop bundle tracing so auditing
    // up to `MAX_WASM_TRACE_NODES` transactions stays responsive on browser threads.
    cfg.boltzmann.max_txos = cfg.boltzmann.max_txos.min(MAX_WASM_TRACE_BOLTZMANN_TXOS);
    cfg.boltzmann.max_steps = cfg.boltzmann.max_steps.min(MAX_WASM_TRACE_BOLTZMANN_STEPS);

    if let Some(dir) = opts.direction {
        cfg.direction = dir;
    }
    if let Some(depth) = opts.max_depth {
        if depth > MAX_WASM_TRACE_DEPTH {
            return Err(WasmError::InvalidInput(format!(
                "max_depth ({depth}) exceeds WASM limit ({MAX_WASM_TRACE_DEPTH})"
            )));
        }
        cfg.max_depth = depth;
    }
    if let Some(nodes) = opts.max_nodes {
        if nodes == 0 || nodes > MAX_WASM_TRACE_NODES {
            return Err(WasmError::InvalidInput(format!(
                "max_nodes must be between 1 and {MAX_WASM_TRACE_NODES}"
            )));
        }
        cfg.max_nodes = nodes;
    }
    if let Some(edges) = opts.max_edges {
        if edges > MAX_WASM_TRACE_EDGES {
            return Err(WasmError::InvalidInput(format!(
                "max_edges ({edges}) exceeds WASM limit ({MAX_WASM_TRACE_EDGES})"
            )));
        }
        cfg.max_edges = edges;
    }
    if let Some(min_val) = opts.min_value_sats {
        cfg.min_value_sats = min_val;
    }
    if let Some(fanout) = opts.max_hub_fanout {
        if fanout == 0 || fanout > MAX_WASM_HUB_FANOUT {
            return Err(WasmError::InvalidInput(format!(
                "max_hub_fanout must be between 1 and {MAX_WASM_HUB_FANOUT}"
            )));
        }
        cfg.max_hub_fanout = fanout;
    }
    if let Some(stop_cj) = opts.stop_at_coinjoin {
        cfg.stop_at_coinjoin = stop_cj;
    }
    if let Some(follow) = opts.follow_policy {
        cfg.follow_policy = follow;
    }
    if let Some(cluster_mode) = opts.cluster_mode {
        cfg.cluster_mode = cluster_mode;
    }
    if let Some(min_peel) = opts.min_peel_chain_len {
        if min_peel < 2 {
            return Err(WasmError::InvalidInput(
                "min_peel_chain_len must be at least 2".to_string(),
            ));
        }
        cfg.min_peel_chain_len = min_peel;
    }
    if let Some(audit_nodes) = opts.audit_nodes {
        cfg.audit_nodes = audit_nodes;
    }
    cfg.validate()?;
    Ok(cfg)
}

/// Poll an exclusively synchronous in-memory future using `Waker::noop()` (zero unsafe, zero runtime).
fn poll_in_memory_future<F: Future>(fut: F) -> Result<F::Output, WasmError> {
    let waker = Waker::noop();
    let mut cx = Context::from_waker(waker);
    let mut pinned = pin!(fut);
    match pinned.as_mut().poll(&mut cx) {
        Poll::Ready(out) => Ok(out),
        Poll::Pending => Err(WasmError::Internal(
            "offline in-memory trace unexpectedly yielded Pending".to_string(),
        )),
    }
}
