//! HTTP and Server-Sent Events (SSE) API routes for `pathfinder-server`.
//!
//! All CPU-heavy synchronous computations (`audit`, `psbt`, `plan`, offline bundle tracing,
//! and graph rendering) execute on Tokio's blocking pool under bounded concurrency permits so
//! async I/O and health checks stay responsive. Streaming traces (`POST /api/v1/trace/stream`)
//! abort immediately on client disconnect via `tokio::select!` on `tx.closed()` and release
//! their concurrency permit before waiting on final SSE delivery.

use std::collections::{BTreeMap, BTreeSet};
use std::convert::Infallible;
use std::pin::Pin;
use std::str::FromStr;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use axum::body::Bytes;
use axum::extract::rejection::{BytesRejection, JsonRejection, QueryRejection};
use axum::extract::{DefaultBodyLimit, FromRequest, FromRequestParts, Query, Request, State};
use axum::http::request::Parts;
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router, middleware};
use bitcoin::consensus::encode::deserialize_hex;
use bitcoin::{Amount, Network, OutPoint, Transaction, TxOut, Txid};
use futures_util::Stream;
use pathfinder_core::export::{audit_findings_to_csv, audit_report_to_dot, audit_report_to_json};
use pathfinder_core::{
    AuditOptions, AuditReport, Bip329LabelStore, BoltzmannConfig, ConsolidationPlan,
    ConsolidationRequest, PrivacyIsland, PrivacyTier, PsbtAuditError, ResolvedTransaction,
    SCHEMA_VERSION, ScriptClass, TxStatus, WalletUtxo, apply_bip329_records, audit_psbt_with_tip,
    audit_transaction_with_options, build_privacy_islands, parse_bip329_jsonl, parse_psbt,
    parse_psbt_bytes, simulate_consolidation,
};
use pathfinder_graph::{
    ClusterMode, DotExportOptions, FollowPolicy, InMemoryDataSource, MermaidExportOptions,
    TerminalReason, TraceConfig, TraceDirection, TraceGraph, TraceObserver, TraceProgress,
    TraceSeed, TraceWarning, build_collapsed_graph, collapsed_graph_to_json, trace_edges_to_csv,
    trace_graph_to_dot, trace_graph_to_json, trace_graph_to_mermaid, trace_with_observer,
};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use tokio::sync::mpsc;

use crate::backend::BackendHealthSnapshot;
use crate::config::{
    SERVER_MAX_BIP329_RECORDS, SERVER_MAX_BUNDLE_TXS, SERVER_MAX_CONSOLIDATION_INPUTS,
    SERVER_MAX_HUB_FANOUT, SERVER_MAX_PLAN_UTXOS, SERVER_MAX_TRACE_DEPTH, SERVER_MAX_TRACE_EDGES,
    SERVER_MAX_TRACE_NODES, SERVER_MAX_TX_IO_TOTAL, SERVER_MAX_TX_WEIGHT_WU,
};
use crate::error::{ApiError, ErrorDetail, ErrorEnvelope, sanitize_error_text};
use crate::security::security_middleware;
use crate::state::AppState;

/// Maximum time an SSE task waits to deliver its final `result`/`error` frame after releasing
/// its trace permit (protects against stalled slowloris consumers leaking memory).
const SSE_FINAL_SEND_TIMEOUT: Duration = Duration::from_secs(15);

/// JSON extractor that converts all Axum `JsonRejection` variants into sanitized [`ApiError`] JSON envelopes.
struct ValidatedJson<T>(T);

impl<S, T> FromRequest<S> for ValidatedJson<T>
where
    T: DeserializeOwned,
    S: Send + Sync,
{
    type Rejection = ApiError;

    async fn from_request(req: Request, state: &S) -> Result<Self, Self::Rejection> {
        match Json::<T>::from_request(req, state).await {
            Ok(Json(val)) => Ok(Self(val)),
            Err(rej) => Err(map_json_rejection(rej)),
        }
    }
}

/// Raw bytes extractor mapping `BytesRejection` cleanly to [`ApiError`] JSON envelopes.
struct ValidatedBytes(Bytes);

impl<S> FromRequest<S> for ValidatedBytes
where
    S: Send + Sync,
{
    type Rejection = ApiError;

    async fn from_request(req: Request, state: &S) -> Result<Self, Self::Rejection> {
        match Bytes::from_request(req, state).await {
            Ok(bytes) => Ok(Self(bytes)),
            Err(rej) => Err(map_bytes_rejection(rej)),
        }
    }
}

/// Query extractor mapping `QueryRejection` cleanly to [`ApiError`] JSON envelopes.
struct ValidatedQuery<T>(T);

impl<S, T> FromRequestParts<S> for ValidatedQuery<T>
where
    T: DeserializeOwned,
    S: Send + Sync,
{
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        match Query::<T>::from_request_parts(parts, state).await {
            Ok(Query(val)) => Ok(Self(val)),
            Err(rej) => Err(map_query_rejection(rej)),
        }
    }
}

fn map_json_rejection(rej: JsonRejection) -> ApiError {
    match rej {
        JsonRejection::MissingJsonContentType(_) => {
            ApiError::UnsupportedMediaType("expected 'Content-Type: application/json'".to_string())
        }
        JsonRejection::BytesRejection(b) => map_bytes_rejection(b),
        other => ApiError::bad_request("invalid_json", other.body_text()),
    }
}

fn map_bytes_rejection(rej: BytesRejection) -> ApiError {
    if rej.status() == StatusCode::PAYLOAD_TOO_LARGE {
        ApiError::PayloadTooLarge("request body exceeded server limit".to_string())
    } else {
        ApiError::bad_request("invalid_body", rej.body_text())
    }
}

fn map_query_rejection(rej: QueryRejection) -> ApiError {
    ApiError::bad_request("invalid_query", rej.body_text())
}

/// Build the full Axum [`Router`] with the embedded Web UI (`/` & `/assets/*`),
/// `/api/v1/*` endpoints, body limits, JSON fallbacks, and security middleware.
pub fn build_router(state: AppState) -> Router {
    let max_body = state.limits.max_body_bytes;
    Router::new()
        .merge(crate::ui::ui_routes())
        .route("/api/v1/health", get(handle_health))
        .route("/api/v1/audit", post(handle_audit))
        .route("/api/v1/psbt", post(handle_psbt))
        .route("/api/v1/plan", post(handle_plan))
        .route("/api/v1/trace", post(handle_trace))
        .route("/api/v1/trace/stream", post(handle_trace_stream))
        .fallback(handle_not_found)
        .method_not_allowed_fallback(handle_method_not_allowed)
        .layer(DefaultBodyLimit::max(max_body))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            security_middleware,
        ))
        .with_state(state)
}

async fn handle_not_found() -> ApiError {
    ApiError::NotFound("API endpoint not found".to_string())
}

async fn handle_method_not_allowed() -> ApiError {
    ApiError::MethodNotAllowed("HTTP method not allowed for this endpoint".to_string())
}

/// Response body for `GET /api/v1/health`.
#[derive(Debug, Clone, Serialize)]
pub struct HealthResponse {
    /// Pathfinder JSON schema version (`pathfinder_core::SCHEMA_VERSION`).
    pub schema_version: u32,
    /// `pathfinder-server` crate version.
    pub server_version: &'static str,
    /// Whether the server is running in `--public-mode` (e.g. `pathfinder.wehodlbtc.com`).
    pub public_mode: bool,
    /// Whether the server currently enforces `TraceConfig::public_safe()` trace ceilings
    /// (true under `--public-mode`, or on a `PublicThirdParty` backend without `--allow-unbounded-public`).
    pub enforce_public_trace_caps: bool,
    /// Live backend health snapshot.
    #[serde(flatten)]
    pub backend: BackendHealthSnapshot,
}

/// Output format accepted by `/api/v1/audit` and `/api/v1/psbt`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AuditOutputFormat {
    /// Canonical [`AuditReport`] JSON (default).
    #[default]
    Json,
    /// RFC-4180 formula-safe findings CSV.
    Csv,
    /// Exact-integer Graphviz DOT Boltzmann linkability graph.
    Dot,
}

/// Output format accepted by `/api/v1/trace` and `/api/v1/trace/stream`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TraceOutputFormat {
    /// Canonical [`TraceGraph`] (or `CollapsedGraph` when `collapsed: true`) JSON (default).
    #[default]
    Json,
    /// RFC-4180 formula-safe directed UTXO edge CSV.
    Csv,
    /// Collision-free Graphviz DOT diagram.
    Dot,
    /// Directive-safe Mermaid `flowchart LR` diagram.
    Mermaid,
}

/// Request payload for `POST /api/v1/audit`.
///
/// Provide exactly one of `txid` (online lookup), `raw_hex` (offline hex + optional `prevouts`),
/// or `resolved_tx` (offline pre-resolved transaction JSON).
#[derive(Debug, Clone, Deserialize)]
pub struct AuditRequest {
    /// Transaction ID to fetch from the configured online backend.
    pub txid: Option<String>,
    /// Raw consensus transaction hex to audit offline.
    pub raw_hex: Option<String>,
    /// Optional aligned input prevouts (`Vec<Option<TxOut>>`) for offline `raw_hex` audits.
    pub prevouts: Option<Vec<Option<TxOut>>>,
    /// Pre-resolved [`ResolvedTransaction`] payload to audit offline (consensus-verified).
    pub resolved_tx: Option<ResolvedTransaction>,
    /// Optional Bitcoin network string for offline audits (defaults to server network).
    pub network: Option<String>,
    /// Optional chain tip height override for offline relative `nLockTime` checks.
    pub tip_height: Option<u32>,
    /// Use tighter SSR-safe Boltzmann bounds instead of default CLI/WASM bounds.
    #[serde(default)]
    pub ssr_bounds: bool,
    /// Desired response format (`json`, `csv`, or `dot`).
    #[serde(default)]
    pub format: AuditOutputFormat,
}

/// Request payload for `POST /api/v1/psbt` when sent as `application/json`.
#[derive(Debug, Clone, Deserialize)]
pub struct PsbtRequest {
    /// Base64 or hex encoded BIP-174 PSBT string.
    pub psbt: String,
    /// Optional Bitcoin network string (defaults to server network).
    pub network: Option<String>,
    /// Optional chain tip height for relative `nLockTime` anti-fee-sniping checks.
    pub tip_height: Option<u32>,
    /// Use tighter SSR-safe Boltzmann bounds.
    #[serde(default)]
    pub ssr_bounds: bool,
    /// Desired response format (`json`, `csv`, or `dot`).
    #[serde(default)]
    pub format: AuditOutputFormat,
}

/// Optional query parameters for binary `application/octet-stream` uploads to `POST /api/v1/psbt`.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct PsbtBinaryQuery {
    /// Optional Bitcoin network string (defaults to server network).
    pub network: Option<String>,
    /// Optional chain tip height for relative `nLockTime` anti-fee-sniping checks.
    pub tip_height: Option<u32>,
    /// Use tighter SSR-safe Boltzmann bounds.
    pub ssr_bounds: bool,
    /// Desired response format (`json`, `csv`, or `dot`).
    pub format: AuditOutputFormat,
}

/// Request payload for `POST /api/v1/plan` (100% offline).
#[derive(Debug, Clone, Deserialize)]
pub struct PlanRequest {
    /// Local wallet UTXO inventory (capped at [`SERVER_MAX_PLAN_UTXOS`]).
    pub utxos: Vec<WalletUtxo>,
    /// Optional BIP-329 JSONL wallet labels applied strictly locally (capped at [`SERVER_MAX_BIP329_RECORDS`]).
    pub bip329_jsonl: Option<String>,
    /// Optional outpoints (`txid:vout`) to simulate consolidating. Omit to return Privacy Islands only.
    #[serde(default)]
    pub selected_outpoints: Vec<OutPoint>,
    /// Target consolidation fee rate in sat/vB (default `5.0`).
    #[serde(default = "default_fee_rate")]
    pub target_fee_rate_sat_vb: f64,
    /// Expected future high-fee rate in sat/vB (default `50.0`).
    #[serde(default = "default_future_fee_rate")]
    pub future_fee_rate_sat_vb: f64,
    /// Destination script class for simulated consolidation (default `P2wpkh`).
    #[serde(default = "default_dest_script")]
    pub destination_script_class: ScriptClass,
    /// Optional Bitcoin network string (defaults to server network).
    pub network: Option<String>,
    /// Use tighter SSR-safe Boltzmann bounds when auditing the simulated consolidation tx.
    #[serde(default)]
    pub ssr_bounds: bool,
}

const fn default_fee_rate() -> f64 {
    5.0
}

const fn default_future_fee_rate() -> f64 {
    50.0
}

const fn default_dest_script() -> ScriptClass {
    ScriptClass::P2wpkh
}

/// Response body for `POST /api/v1/plan`.
#[derive(Debug, Clone, Serialize)]
pub struct PlanResponse {
    /// Pathfinder JSON schema version.
    pub schema_version: u32,
    /// Discovered on-chain Privacy Islands.
    pub islands: Vec<PrivacyIsland>,
    /// Simulated consolidation plan when `selected_outpoints` was non-empty.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub plan: Option<ConsolidationPlan>,
}

/// Optional trace tuning parameters in [`TraceRequest`].
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct TraceRequestConfig {
    /// Traversal direction (`backward`, `forward`, or `bidirectional`).
    pub direction: Option<TraceDirection>,
    /// Maximum hop depth (clamped/validated by server and privacy tier).
    pub max_depth: Option<usize>,
    /// Hard cap on visited transaction nodes.
    pub max_nodes: Option<usize>,
    /// Hard cap on recorded directed edges.
    pub max_edges: Option<usize>,
    /// Skip branches strictly below this satoshi value.
    pub min_value_sats: Option<u64>,
    /// Stop expanding through transactions with fanout above this cap.
    pub max_hub_fanout: Option<usize>,
    /// Stop expanding past equal-output CoinJoin transactions (default `true`).
    pub stop_at_coinjoin: Option<bool>,
    /// Branch follow policy.
    pub follow_policy: Option<FollowPolicy>,
    /// Clustering aggressiveness mode.
    pub cluster_mode: Option<ClusterMode>,
    /// Fail instead of degrading gracefully when `bidirectional` runs on a Core-only node.
    pub require_full_direction: bool,
    /// Minimum linear chain length for peel-chain collapse.
    pub min_peel_chain_len: Option<usize>,
    /// Run full three-layer privacy audits on every visited node (default `true`).
    pub audit_nodes: Option<bool>,
    /// Use tighter SSR-safe Boltzmann bounds per visited node.
    pub ssr_bounds: bool,
}

/// Request payload for `POST /api/v1/trace` and `POST /api/v1/trace/stream`.
#[derive(Debug, Clone, Deserialize)]
pub struct TraceRequest {
    /// Starting seed (`<txid>` or `<txid>:<vout>`).
    pub seed: String,
    /// Optional offline transaction bundle (`Vec<ResolvedTransaction>`). When provided, runs 100% offline.
    pub bundle: Option<Vec<ResolvedTransaction>>,
    /// Optional BIP-329 JSONL wallet labels applied strictly locally.
    pub bip329_jsonl: Option<String>,
    /// Optional Bitcoin network string for offline bundle traces (defaults to bundle/server network).
    pub network: Option<String>,
    /// Optional trace configuration overrides.
    #[serde(default)]
    pub config: TraceRequestConfig,
    /// Summarize detected peel chains into collapsed super-nodes (`json`, `dot`, `mermaid`).
    #[serde(default)]
    pub collapsed: bool,
    /// Desired response format (`json`, `csv`, `dot`, or `mermaid`).
    #[serde(default)]
    pub format: TraceOutputFormat,
}

async fn handle_health(State(state): State<AppState>) -> impl IntoResponse {
    let snapshot = state.backend.probe_health().await;
    let is_public_third_party = state
        .backend
        .online_source()
        .is_some_and(|src| src.privacy_tier() == PrivacyTier::PublicThirdParty);
    let enforce_public_trace_caps =
        state.limits.public_mode || (is_public_third_party && !state.limits.allow_unbounded_public);
    let status = if snapshot.reachable {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    (
        status,
        Json(HealthResponse {
            schema_version: SCHEMA_VERSION,
            server_version: env!("CARGO_PKG_VERSION"),
            public_mode: state.limits.public_mode,
            enforce_public_trace_caps,
            backend: snapshot,
        }),
    )
}

async fn handle_audit(
    State(state): State<AppState>,
    ValidatedJson(req): ValidatedJson<AuditRequest>,
) -> Result<Response, ApiError> {
    let source_count = usize::from(req.txid.is_some())
        + usize::from(req.raw_hex.is_some())
        + usize::from(req.resolved_tx.is_some());
    if source_count != 1 {
        return Err(ApiError::bad_request(
            "invalid_audit_input",
            "provide exactly one of 'txid', 'raw_hex', or 'resolved_tx'",
        ));
    }

    let boltzmann = if req.ssr_bounds || state.limits.public_mode {
        BoltzmannConfig::ssr_safe()
    } else {
        BoltzmannConfig::cli_and_wasm()
    };
    let format = req.format;
    let default_net = state.backend.network();

    // Perform network I/O BEFORE acquiring the CPU `audit_semaphore` so slow RPC/Tor queries
    // cannot starve offline PSBT/hex/planner CPU permits.
    let (online_rtx, online_tip) = if let Some(txid_str) = req.txid.as_deref() {
        if req.prevouts.is_some() {
            return Err(ApiError::bad_request(
                "conflicting_fields",
                "'prevouts' cannot be combined with online 'txid' lookup",
            ));
        }
        if let Some(net_str) = req.network.as_deref() {
            let requested = parse_network(Some(net_str), default_net)?;
            if requested != default_net {
                return Err(ApiError::bad_request(
                    "network_mismatch",
                    format!(
                        "requested network {requested:?} does not match configured backend network {default_net:?}"
                    ),
                ));
            }
        }
        let txid = Txid::from_str(txid_str.trim())
            .map_err(|e| ApiError::bad_request("invalid_txid", format!("invalid txid: {e}")))?;
        let source = state.backend.online_source().ok_or_else(|| {
            ApiError::ServiceUnavailable(
                "server is running in offline mode; pass 'raw_hex' or 'resolved_tx', or configure a node backend"
                    .to_string(),
            )
        })?;
        let tx = source
            .get_resolved_transaction(&txid)
            .await
            .map_err(|e| ApiError::from_blockchain(&e))?;
        // Only query `get_tip_height()` when auditing an unconfirmed transaction (confirmed txs
        // compare `nLockTime` against their own `block_height`, saving an RPC round-trip).
        let tip = if matches!(tx.status, TxStatus::Mempool { .. } | TxStatus::UnsignedPsbt) {
            source.get_tip_height().await.ok()
        } else {
            None
        };
        (Some(tx), tip)
    } else {
        if req.resolved_tx.is_some() && req.prevouts.is_some() {
            return Err(ApiError::bad_request(
                "conflicting_fields",
                "'prevouts' cannot be combined with 'resolved_tx'",
            ));
        }
        (None, req.tip_height)
    };

    let _permit = state
        .audit_semaphore
        .clone()
        .try_acquire_owned()
        .map_err(|_| {
            ApiError::TooManyRequests("audit concurrency limit reached; retry shortly".to_string())
        })?;

    let (content_type, rendered) =
        tokio::task::spawn_blocking(move || -> Result<(&'static str, String), ApiError> {
            let rtx = if let Some(tx) = online_rtx {
                tx
            } else if let Some(raw_hex) = req.raw_hex.as_deref() {
                let network = parse_network(req.network.as_deref(), default_net)?;
                let cleaned: String = raw_hex
                    .strip_prefix('\u{FEFF}')
                    .unwrap_or(raw_hex)
                    .chars()
                    .filter(|c| !c.is_whitespace())
                    .collect();
                if cleaned.is_empty() {
                    return Err(ApiError::bad_request(
                        "empty_raw_hex",
                        "raw_hex cannot be empty",
                    ));
                }
                let tx: Transaction = deserialize_hex(&cleaned).map_err(|e| {
                    ApiError::bad_request(
                        "invalid_raw_hex",
                        format!("invalid transaction hex: {e}"),
                    )
                })?;
                let prevouts = match req.prevouts {
                    Some(p) => {
                        if p.len() != tx.input.len() {
                            return Err(ApiError::bad_request(
                                "prevout_count_mismatch",
                                format!(
                                    "prevouts count ({}) does not match input count ({})",
                                    p.len(),
                                    tx.input.len()
                                ),
                            ));
                        }
                        p
                    }
                    None => vec![None; tx.input.len()],
                };
                let resolved = ResolvedTransaction::from_tx_and_prevouts(
                    tx,
                    prevouts,
                    TxStatus::Mempool { first_seen: None },
                    network,
                );
                validate_resolved_tx(&resolved, Some(network))?;
                resolved
            } else if let Some(rtx) = req.resolved_tx {
                let expected_net = match req.network.as_deref() {
                    Some(raw) => Some(parse_network(Some(raw), default_net)?),
                    None => None,
                };
                validate_resolved_tx(&rtx, expected_net)?;
                rtx
            } else {
                return Err(ApiError::bad_request(
                    "invalid_audit_input",
                    "provide exactly one of 'txid', 'raw_hex', or 'resolved_tx'",
                ));
            };

            let mut opts = AuditOptions::default();
            opts.tip_height = online_tip;
            let report = audit_transaction_with_options(&rtx, &boltzmann, &opts);
            render_audit_payload(&report, format)
        })
        .await
        .map_err(|e| ApiError::Internal(format!("audit task failed: {e}")))??;

    Ok(plain_typed_response(content_type, rendered))
}

async fn handle_psbt(
    State(state): State<AppState>,
    headers: HeaderMap,
    ValidatedQuery(bin_query): ValidatedQuery<PsbtBinaryQuery>,
    ValidatedBytes(body): ValidatedBytes,
) -> Result<Response, ApiError> {
    if state.limits.public_mode {
        return Err(ApiError::PublicModeDisabled(
            "server-side PSBT uploads are disabled in public mode so personal transactions never leave your device; inspect PSBTs offline via pathfinder-wasm or local pathfinder-cli".to_string(),
        ));
    }
    if body.is_empty() {
        return Err(ApiError::bad_request(
            "empty_psbt",
            "PSBT request body cannot be empty",
        ));
    }

    // Strictly require non-simple media types (`application/json` or `application/octet-stream`)
    // so browsers cannot send cross-site CSRF payloads as `text/plain` without preflight.
    let media_type = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .and_then(|ct| ct.split(';').next())
        .map(|m| m.trim().to_ascii_lowercase());

    let is_binary_psbt = match media_type.as_deref() {
        Some("application/octet-stream") => true,
        Some("application/json") => false,
        _ => {
            return Err(ApiError::UnsupportedMediaType(
                "expected 'Content-Type: application/json' or 'application/octet-stream'"
                    .to_string(),
            ));
        }
    };

    let _permit = state
        .audit_semaphore
        .clone()
        .try_acquire_owned()
        .map_err(|_| {
            ApiError::TooManyRequests("audit concurrency limit reached; retry shortly".to_string())
        })?;

    let default_net = state.backend.network();

    let (content_type, rendered) = if is_binary_psbt {
        let network = parse_network(bin_query.network.as_deref(), default_net)?;
        let boltzmann = if bin_query.ssr_bounds {
            BoltzmannConfig::ssr_safe()
        } else {
            BoltzmannConfig::cli_and_wasm()
        };
        let format = bin_query.format;
        let tip_height = bin_query.tip_height;
        let raw_bytes = body.to_vec();

        tokio::task::spawn_blocking(move || -> Result<(&'static str, String), ApiError> {
            let psbt = parse_psbt_bytes(&raw_bytes).map_err(map_psbt_error)?;
            let report = audit_psbt_with_tip(&psbt, network, &boltzmann, tip_height)
                .map_err(map_psbt_error)?;
            render_audit_payload(&report, format)
        })
        .await
        .map_err(|e| ApiError::Internal(format!("PSBT audit task failed: {e}")))??
    } else {
        let req: PsbtRequest = serde_json::from_slice(&body).map_err(|e| {
            ApiError::bad_request("invalid_json", format!("invalid PSBT JSON: {e}"))
        })?;
        let network = parse_network(req.network.as_deref(), default_net)?;
        let boltzmann = if req.ssr_bounds {
            BoltzmannConfig::ssr_safe()
        } else {
            BoltzmannConfig::cli_and_wasm()
        };
        let psbt_str = req.psbt;
        let format = req.format;
        let tip_height = req.tip_height;

        tokio::task::spawn_blocking(move || -> Result<(&'static str, String), ApiError> {
            let cleaned = psbt_str
                .strip_prefix('\u{FEFF}')
                .unwrap_or(&psbt_str)
                .trim();
            let psbt = parse_psbt(cleaned).map_err(map_psbt_error)?;
            let report = audit_psbt_with_tip(&psbt, network, &boltzmann, tip_height)
                .map_err(map_psbt_error)?;
            render_audit_payload(&report, format)
        })
        .await
        .map_err(|e| ApiError::Internal(format!("PSBT audit task failed: {e}")))??
    };

    Ok(plain_typed_response(content_type, rendered))
}

fn map_psbt_error(err: PsbtAuditError) -> ApiError {
    match err {
        PsbtAuditError::TooLarge { .. } => ApiError::PayloadTooLarge(err.to_string()),
        other => ApiError::bad_request("invalid_psbt", other.to_string()),
    }
}

async fn handle_plan(
    State(state): State<AppState>,
    ValidatedJson(req): ValidatedJson<PlanRequest>,
) -> Result<Json<PlanResponse>, ApiError> {
    if state.limits.public_mode {
        return Err(ApiError::PublicModeDisabled(
            "server-side UTXO/BIP-329 planner uploads are disabled in public mode so personal wallet labels never leave your device; plan consolidations offline via pathfinder-wasm or local pathfinder-cli".to_string(),
        ));
    }
    if !req.target_fee_rate_sat_vb.is_finite()
        || req.target_fee_rate_sat_vb < 0.0
        || !req.future_fee_rate_sat_vb.is_finite()
        || req.future_fee_rate_sat_vb < 0.0
    {
        return Err(ApiError::bad_request(
            "invalid_fee_rate",
            "fee rates must be finite and non-negative",
        ));
    }
    if req.utxos.len() > SERVER_MAX_PLAN_UTXOS {
        return Err(ApiError::PayloadTooLarge(format!(
            "UTXO inventory contains {} entries, exceeding server limit ({SERVER_MAX_PLAN_UTXOS})",
            req.utxos.len()
        )));
    }
    if req.selected_outpoints.len() > SERVER_MAX_CONSOLIDATION_INPUTS {
        return Err(ApiError::PayloadTooLarge(format!(
            "selected_outpoints contains {} entries, exceeding server limit ({SERVER_MAX_CONSOLIDATION_INPUTS})",
            req.selected_outpoints.len()
        )));
    }

    let _permit = state
        .audit_semaphore
        .clone()
        .try_acquire_owned()
        .map_err(|_| {
            ApiError::TooManyRequests(
                "planner concurrency limit reached; retry shortly".to_string(),
            )
        })?;

    let network = parse_network(req.network.as_deref(), state.backend.network())?;
    let boltzmann = if req.ssr_bounds || state.limits.public_mode {
        BoltzmannConfig::ssr_safe()
    } else {
        BoltzmannConfig::cli_and_wasm()
    };

    let response = tokio::task::spawn_blocking(move || -> Result<PlanResponse, ApiError> {
        let mut utxos = req.utxos;
        if let Some(ref jsonl) = req.bip329_jsonl {
            let cleaned = jsonl.strip_prefix('\u{FEFF}').unwrap_or(jsonl);
            if !cleaned.trim().is_empty() {
                let records = parse_bounded_bip329(cleaned)?;
                apply_bip329_records(&mut utxos, &records);
            }
        }

        let islands = build_privacy_islands(&utxos);
        let plan = if req.selected_outpoints.is_empty() {
            None
        } else {
            let sim_req = ConsolidationRequest {
                selected_outpoints: req.selected_outpoints,
                target_fee_rate_sat_vb: req.target_fee_rate_sat_vb,
                future_fee_rate_sat_vb: req.future_fee_rate_sat_vb,
                destination_script_class: req.destination_script_class,
                network,
            };
            Some(
                simulate_consolidation(&utxos, &sim_req, &boltzmann)
                    .map_err(|e| ApiError::bad_request("invalid_consolidation", e.to_string()))?,
            )
        };

        Ok(PlanResponse {
            schema_version: SCHEMA_VERSION,
            islands,
            plan,
        })
    })
    .await
    .map_err(|e| ApiError::Internal(format!("planner task failed: {e}")))??;

    Ok(Json(response))
}

struct PreparedTrace {
    seed: TraceSeed,
    source: Arc<dyn pathfinder_core::BlockchainDataSource>,
    labels: Option<Bip329LabelStore>,
    config: TraceConfig,
    collapsed: bool,
    format: TraceOutputFormat,
    is_offline_bundle: bool,
}

fn prepare_trace_blocking(state: &AppState, req: TraceRequest) -> Result<PreparedTrace, ApiError> {
    let seed = parse_trace_seed(&req.seed)?;
    let labels = match req.bip329_jsonl.as_deref() {
        Some(raw) => {
            let cleaned = raw.strip_prefix('\u{FEFF}').unwrap_or(raw);
            if cleaned.trim().is_empty() {
                None
            } else {
                if state.limits.public_mode {
                    return Err(ApiError::PublicModeDisabled(
                        "server-side BIP-329 label uploads are disabled in --public-mode; keep personal wallet labels local"
                            .to_string(),
                    ));
                }
                let records = parse_bounded_bip329(cleaned)?;
                Some(Bip329LabelStore::from_records(&records))
            }
        }
        None => None,
    };

    let max_bundle_txs = if state.limits.public_mode {
        TraceConfig::public_safe().max_nodes.saturating_mul(2)
    } else {
        SERVER_MAX_BUNDLE_TXS
    };

    let (source, is_public_third_party, is_offline_bundle): (
        Arc<dyn pathfinder_core::BlockchainDataSource>,
        bool,
        bool,
    ) = if let Some(bundle) = req.bundle {
        if bundle.is_empty() {
            return Err(ApiError::bad_request(
                "empty_bundle",
                "offline trace bundle must contain at least one transaction",
            ));
        }
        if bundle.len() > max_bundle_txs {
            return Err(ApiError::PayloadTooLarge(format!(
                "offline trace bundle contains {} transactions, exceeding maximum ({max_bundle_txs})",
                bundle.len()
            )));
        }
        let network = match req.network.as_deref() {
            Some(raw) => parse_network(Some(raw), state.backend.network())?,
            None => bundle[0].network,
        };
        validate_bundle(&bundle, network)?;
        let inferred_tip = bundle
            .iter()
            .filter_map(|t| match t.status {
                TxStatus::Confirmed { block_height, .. } => Some(block_height),
                _ => None,
            })
            .max();
        (
            Arc::new(InMemoryDataSource::from_transactions(
                network,
                inferred_tip,
                bundle,
            )),
            false,
            true,
        )
    } else {
        let src = state.backend.online_source().ok_or_else(|| {
            ApiError::ServiceUnavailable(
                "server is running in offline mode; supply 'bundle' or configure a node backend"
                    .to_string(),
            )
        })?;
        let is_pub = src.privacy_tier() == PrivacyTier::PublicThirdParty;
        (src, is_pub, false)
    };

    let enforce_public_caps =
        state.limits.public_mode || (is_public_third_party && !state.limits.allow_unbounded_public);
    let config = build_trace_config(&req.config, enforce_public_caps)?;

    Ok(PreparedTrace {
        seed,
        source,
        labels,
        config,
        collapsed: req.collapsed,
        format: req.format,
        is_offline_bundle,
    })
}

async fn handle_trace(
    State(state): State<AppState>,
    ValidatedJson(req): ValidatedJson<TraceRequest>,
) -> Result<Response, ApiError> {
    // Acquire trace semaphore BEFORE bundle hashing/validation so heavy requests are bounded.
    let _permit = state
        .trace_semaphore
        .clone()
        .try_acquire_owned()
        .map_err(|_| {
            ApiError::TooManyRequests("trace concurrency limit reached; retry shortly".to_string())
        })?;

    let state_clone = state.clone();
    let prepared = tokio::task::spawn_blocking(move || prepare_trace_blocking(&state_clone, req))
        .await
        .map_err(|e| ApiError::Internal(format!("trace prep task failed: {e}")))??;

    let mut graph = if prepared.is_offline_bundle {
        let source = prepared.source;
        let labels = prepared.labels;
        let seed = prepared.seed;
        let config = prepared.config;
        tokio::task::spawn_blocking(move || {
            let mut observer = pathfinder_graph::NoopObserver;
            let labels_ref: Option<&dyn pathfinder_core::LabelProvider> = labels
                .as_ref()
                .map(|s| s as &dyn pathfinder_core::LabelProvider);
            poll_in_memory_trace(trace_with_observer(
                source.as_ref(),
                labels_ref,
                seed,
                &config,
                &mut observer,
            ))
        })
        .await
        .map_err(|e| ApiError::Internal(format!("offline trace task failed: {e}")))??
    } else {
        let mut observer = pathfinder_graph::NoopObserver;
        let labels_ref: Option<&dyn pathfinder_core::LabelProvider> = prepared
            .labels
            .as_ref()
            .map(|s| s as &dyn pathfinder_core::LabelProvider);
        trace_with_observer(
            prepared.source.as_ref(),
            labels_ref,
            prepared.seed,
            &prepared.config,
            &mut observer,
        )
        .await
        .map_err(|e| ApiError::from_trace(&e))?
    };

    sanitize_trace_graph(&mut graph);
    let collapsed = prepared.collapsed;
    let format = prepared.format;
    let (content_type, payload) =
        tokio::task::spawn_blocking(move || render_trace_payload(&graph, collapsed, format, true))
            .await
            .map_err(|e| ApiError::Internal(format!("trace render task failed: {e}")))??;

    Ok(plain_typed_response(content_type, payload))
}

enum SseMessage {
    Progress(TraceProgress),
    Result(String),
    Error { code: &'static str, message: String },
}

struct ChannelTraceObserver {
    tx: mpsc::Sender<SseMessage>,
}

impl TraceObserver for ChannelTraceObserver {
    fn on_progress(&mut self, progress: &TraceProgress) {
        // Never block the tracer if the SSE client lags; progress waves are best-effort.
        let _ = self.tx.try_send(SseMessage::Progress(*progress));
    }

    fn should_cancel(&self) -> bool {
        self.tx.is_closed()
    }
}

struct SseReceiverStream {
    rx: mpsc::Receiver<SseMessage>,
}

impl Stream for SseReceiverStream {
    type Item = Result<Event, Infallible>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        match self.rx.poll_recv(cx) {
            Poll::Ready(Some(msg)) => {
                let event = match msg {
                    SseMessage::Progress(progress) => {
                        let data =
                            serde_json::to_string(&progress).unwrap_or_else(|_| "{}".to_string());
                        Event::default().event("progress").data(data)
                    }
                    SseMessage::Result(payload) => Event::default().event("result").data(payload),
                    SseMessage::Error { code, message } => {
                        let envelope = ErrorEnvelope {
                            error: ErrorDetail { code, message },
                        };
                        let data = serde_json::to_string(&envelope).unwrap_or_else(|_| {
                            r#"{"error":{"code":"internal_error","message":"serialization failed"}}"#
                                .to_string()
                        });
                        Event::default().event("error").data(data)
                    }
                };
                Poll::Ready(Some(Ok(event)))
            }
            Poll::Ready(None) => Poll::Ready(None),
            Poll::Pending => Poll::Pending,
        }
    }
}

async fn handle_trace_stream(
    State(state): State<AppState>,
    ValidatedJson(req): ValidatedJson<TraceRequest>,
) -> Result<Sse<impl Stream<Item = Result<Event, Infallible>>>, ApiError> {
    let permit = state
        .trace_semaphore
        .clone()
        .try_acquire_owned()
        .map_err(|_| {
            ApiError::TooManyRequests("trace concurrency limit reached; retry shortly".to_string())
        })?;

    let state_clone = state.clone();
    let prepared = tokio::task::spawn_blocking(move || prepare_trace_blocking(&state_clone, req))
        .await
        .map_err(|e| ApiError::Internal(format!("trace prep task failed: {e}")))??;

    let (tx, rx) = mpsc::channel::<SseMessage>(64);

    tokio::spawn(async move {
        let outcome = if prepared.is_offline_bundle {
            let source = prepared.source;
            let labels = prepared.labels;
            let seed = prepared.seed;
            let config = prepared.config;
            let obs_tx = tx.clone();
            tokio::select! {
                biased;
                () = tx.closed() => {
                    drop(permit);
                    return;
                }
                res = tokio::task::spawn_blocking(move || {
                    let mut observer = ChannelTraceObserver { tx: obs_tx };
                    let labels_ref: Option<&dyn pathfinder_core::LabelProvider> = labels
                        .as_ref()
                        .map(|s| s as &dyn pathfinder_core::LabelProvider);
                    poll_in_memory_trace(trace_with_observer(
                        source.as_ref(),
                        labels_ref,
                        seed,
                        &config,
                        &mut observer,
                    ))
                }) => match res {
                    Ok(inner) => inner,
                    Err(e) => Err(ApiError::Internal(format!("offline trace task failed: {e}"))),
                }
            }
        } else {
            let mut observer = ChannelTraceObserver { tx: tx.clone() };
            let labels_ref: Option<&dyn pathfinder_core::LabelProvider> = prepared
                .labels
                .as_ref()
                .map(|s| s as &dyn pathfinder_core::LabelProvider);
            // `tokio::select!` immediately cancels in-flight RPC/Electrum/Esplora futures on client disconnect.
            tokio::select! {
                biased;
                () = tx.closed() => {
                    drop(observer);
                    drop(permit);
                    return;
                }
                res = trace_with_observer(
                    prepared.source.as_ref(),
                    labels_ref,
                    prepared.seed,
                    &prepared.config,
                    &mut observer,
                ) => {
                    drop(observer);
                    res.map_err(|e| ApiError::from_trace(&e))
                }
            }
        };

        let final_msg = match outcome {
            Ok(mut graph) => {
                sanitize_trace_graph(&mut graph);
                let collapsed = prepared.collapsed;
                let format = prepared.format;
                match tokio::task::spawn_blocking(move || {
                    render_trace_payload(&graph, collapsed, format, false)
                })
                .await
                {
                    Ok(Ok((_, payload))) => SseMessage::Result(payload),
                    Ok(Err(err)) => {
                        let (_, code, message) = err.parts();
                        SseMessage::Error { code, message }
                    }
                    Err(e) => SseMessage::Error {
                        code: "internal_error",
                        message: sanitize_error_text(&format!("trace render task failed: {e}")),
                    },
                }
            }
            Err(api_err) => {
                let (_, code, message) = api_err.parts();
                SseMessage::Error { code, message }
            }
        };

        // Release the trace concurrency permit BEFORE waiting to flush the final SSE frame so a
        // stalled slowloris TCP client can never pin a trace slot.
        drop(permit);

        if !tx.is_closed() {
            let _ = tokio::time::timeout(SSE_FINAL_SEND_TIMEOUT, tx.send(final_msg)).await;
        }
    });

    Ok(Sse::new(SseReceiverStream { rx }).keep_alive(KeepAlive::default()))
}

fn render_audit_payload(
    report: &AuditReport,
    format: AuditOutputFormat,
) -> Result<(&'static str, String), ApiError> {
    match format {
        AuditOutputFormat::Json => {
            let body = audit_report_to_json(report)
                .map_err(|e| ApiError::Internal(format!("failed to serialize AuditReport: {e}")))?;
            Ok(("application/json", body))
        }
        AuditOutputFormat::Csv => Ok(("text/csv; charset=utf-8", audit_findings_to_csv(report))),
        AuditOutputFormat::Dot => Ok((
            "text/vnd.graphviz; charset=utf-8",
            audit_report_to_dot(report),
        )),
    }
}

fn render_trace_payload(
    graph: &TraceGraph,
    collapsed: bool,
    format: TraceOutputFormat,
    pretty_json: bool,
) -> Result<(&'static str, String), ApiError> {
    match format {
        TraceOutputFormat::Json => {
            let body = if collapsed {
                let c = build_collapsed_graph(graph);
                if pretty_json {
                    collapsed_graph_to_json(&c)
                } else {
                    serde_json::to_string(&c)
                }
                .map_err(|e| {
                    ApiError::Internal(format!("failed to serialize collapsed JSON: {e}"))
                })?
            } else {
                if pretty_json {
                    trace_graph_to_json(graph)
                } else {
                    serde_json::to_string(graph)
                }
                .map_err(|e| ApiError::Internal(format!("failed to serialize trace JSON: {e}")))?
            };
            Ok(("application/json", body))
        }
        TraceOutputFormat::Csv => Ok(("text/csv; charset=utf-8", trace_edges_to_csv(graph))),
        TraceOutputFormat::Dot => {
            let opts = DotExportOptions {
                collapsed,
                ..Default::default()
            };
            Ok((
                "text/vnd.graphviz; charset=utf-8",
                trace_graph_to_dot(graph, &opts),
            ))
        }
        TraceOutputFormat::Mermaid => {
            let opts = MermaidExportOptions {
                collapsed,
                ..Default::default()
            };
            Ok((
                "text/plain; charset=utf-8",
                trace_graph_to_mermaid(graph, &opts),
            ))
        }
    }
}

/// Scrub backend warnings and missing-data branch reasons so embedded URL credentials or control
/// bytes from upstream daemons never pass into HTTP/SSE responses.
fn sanitize_trace_graph(graph: &mut TraceGraph) {
    for warning in &mut graph.warnings {
        match warning {
            TraceWarning::BranchFetchFailed { detail, .. }
            | TraceWarning::OutspendFetchFailed { detail, .. }
            | TraceWarning::TipHeightUnavailable { detail } => {
                *detail = sanitize_error_text(detail);
            }
            _ => {}
        }
    }
    for node in graph.nodes.values_mut() {
        for terminus in &mut node.termini {
            if let TerminalReason::MissingData { ref mut reason } = terminus.reason {
                *reason = sanitize_error_text(reason);
            }
        }
    }
}

fn plain_typed_response(content_type: &'static str, body: String) -> Response {
    let mut resp = (StatusCode::OK, body).into_response();
    resp.headers_mut()
        .insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    resp
}

fn parse_bounded_bip329(jsonl: &str) -> Result<Vec<pathfinder_core::Bip329Record>, ApiError> {
    let non_empty_lines = jsonl.lines().filter(|l| !l.trim().is_empty()).count();
    if non_empty_lines > SERVER_MAX_BIP329_RECORDS {
        return Err(ApiError::PayloadTooLarge(format!(
            "BIP-329 input contains {non_empty_lines} records, exceeding server limit ({SERVER_MAX_BIP329_RECORDS})"
        )));
    }
    parse_bip329_jsonl(jsonl).map_err(|e| ApiError::bad_request("invalid_bip329", e.to_string()))
}

fn parse_trace_seed(raw: &str) -> Result<TraceSeed, ApiError> {
    if raw.len() > 128 {
        return Err(ApiError::bad_request(
            "invalid_seed",
            "seed exceeds maximum length",
        ));
    }
    let trimmed = raw.strip_prefix('\u{FEFF}').unwrap_or(raw).trim();
    if trimmed.is_empty() {
        return Err(ApiError::bad_request(
            "invalid_seed",
            "seed cannot be empty",
        ));
    }
    if let Some((tx_part, vout_part)) = trimmed.split_once(':') {
        let txid = Txid::from_str(tx_part).map_err(|e| {
            ApiError::bad_request("invalid_seed", format!("invalid txid in seed: {e}"))
        })?;
        let vout = vout_part.parse::<u32>().map_err(|e| {
            ApiError::bad_request("invalid_seed", format!("invalid vout in seed: {e}"))
        })?;
        Ok(TraceSeed::OutPoint {
            outpoint: OutPoint { txid, vout },
        })
    } else {
        let txid = Txid::from_str(trimmed)
            .map_err(|e| ApiError::bad_request("invalid_seed", format!("invalid txid: {e}")))?;
        Ok(TraceSeed::Tx { txid })
    }
}

fn parse_network(raw: Option<&str>, fallback: Network) -> Result<Network, ApiError> {
    match raw {
        None => Ok(fallback),
        Some(s) => {
            let clean = s.strip_prefix('\u{FEFF}').unwrap_or(s).trim();
            match clean.to_ascii_lowercase().as_str() {
                "mainnet" | "bitcoin" | "main" => Ok(Network::Bitcoin),
                "signet" => Ok(Network::Signet),
                "testnet" | "testnet3" => Ok(Network::Testnet),
                "testnet4" => Ok(Network::Testnet4),
                "regtest" => Ok(Network::Regtest),
                _ => Err(ApiError::bad_request(
                    "invalid_network",
                    "unsupported network (expected mainnet, signet, testnet, testnet4, or regtest)",
                )),
            }
        }
    }
}

fn validate_resolved_tx(
    rtx: &ResolvedTransaction,
    expected_network: Option<Network>,
) -> Result<(), ApiError> {
    if let Some(net) = expected_network
        && rtx.network != net
    {
        return Err(ApiError::bad_request(
            "network_mismatch",
            format!(
                "transaction {} network {:?} does not match expected network {:?}",
                rtx.txid, rtx.network, net
            ),
        ));
    }
    if rtx.tx.input.is_empty() || rtx.tx.output.is_empty() {
        return Err(ApiError::bad_request(
            "invalid_transaction",
            format!(
                "transaction {} must have at least one input and output",
                rtx.txid
            ),
        ));
    }
    if rtx.tx.weight().to_wu() > SERVER_MAX_TX_WEIGHT_WU {
        return Err(ApiError::PayloadTooLarge(format!(
            "transaction {} weight exceeds consensus block weight ({SERVER_MAX_TX_WEIGHT_WU} WU)",
            rtx.txid
        )));
    }
    let io_total = rtx.tx.input.len().saturating_add(rtx.tx.output.len());
    if io_total > SERVER_MAX_TX_IO_TOTAL {
        return Err(ApiError::PayloadTooLarge(format!(
            "transaction {} input+output count ({io_total}) exceeds server limit ({SERVER_MAX_TX_IO_TOTAL})",
            rtx.txid
        )));
    }
    let computed = rtx.tx.compute_txid();
    if computed != rtx.txid {
        return Err(ApiError::bad_request(
            "txid_mismatch",
            format!(
                "declared txid {} does not match consensus txid {computed}",
                rtx.txid
            ),
        ));
    }
    if rtx.inputs.len() != rtx.tx.input.len() {
        return Err(ApiError::bad_request(
            "input_count_mismatch",
            format!(
                "transaction {} resolved input count ({}) does not match consensus count ({})",
                rtx.txid,
                rtx.inputs.len(),
                rtx.tx.input.len()
            ),
        ));
    }

    let is_coinbase = rtx.tx.is_coinbase();
    let max_money = Amount::MAX_MONEY.to_sat();
    let mut seen_outpoints: BTreeSet<OutPoint> = BTreeSet::new();

    for (idx, (resolved, txin)) in rtx.inputs.iter().zip(rtx.tx.input.iter()).enumerate() {
        if resolved.outpoint != txin.previous_output {
            return Err(ApiError::bad_request(
                "outpoint_mismatch",
                format!(
                    "transaction {} input #{idx} outpoint {} does not match previous_output {}",
                    rtx.txid, resolved.outpoint, txin.previous_output
                ),
            ));
        }
        if resolved.sequence != txin.sequence {
            return Err(ApiError::bad_request(
                "sequence_mismatch",
                format!(
                    "transaction {} input #{idx} sequence does not match consensus nSequence",
                    rtx.txid
                ),
            ));
        }
        if resolved.witness_items != txin.witness.len() {
            return Err(ApiError::bad_request(
                "witness_mismatch",
                format!(
                    "transaction {} input #{idx} witness_items does not match consensus witness",
                    rtx.txid
                ),
            ));
        }
        let expected_witness_bytes: usize = txin.witness.iter().map(<[u8]>::len).sum();
        if resolved.witness_bytes != expected_witness_bytes {
            return Err(ApiError::bad_request(
                "witness_mismatch",
                format!(
                    "transaction {} input #{idx} witness_bytes does not match consensus witness",
                    rtx.txid
                ),
            ));
        }
        if resolved.script_sig_len != txin.script_sig.len() {
            return Err(ApiError::bad_request(
                "scriptsig_mismatch",
                format!(
                    "transaction {} input #{idx} script_sig_len does not match consensus scriptSig",
                    rtx.txid
                ),
            ));
        }
        if is_coinbase {
            if resolved.prevout.is_some() || resolved.parent_output_count.is_some() {
                return Err(ApiError::bad_request(
                    "invalid_coinbase_prevout",
                    format!(
                        "coinbase transaction {} cannot carry prevout metadata",
                        rtx.txid
                    ),
                ));
            }
        } else {
            if !seen_outpoints.insert(txin.previous_output) {
                return Err(ApiError::bad_request(
                    "duplicate_input_outpoint",
                    format!(
                        "transaction {} spends duplicate outpoint {}",
                        rtx.txid, txin.previous_output
                    ),
                ));
            }
            if let Some(ref prevout) = resolved.prevout
                && prevout.value.to_sat() > max_money
            {
                return Err(ApiError::bad_request(
                    "value_out_of_range",
                    format!(
                        "transaction {} input #{idx} prevout exceeds MAX_MONEY",
                        rtx.txid
                    ),
                ));
            }
        }
    }

    for (idx, txout) in rtx.tx.output.iter().enumerate() {
        if txout.value.to_sat() > max_money {
            return Err(ApiError::bad_request(
                "value_out_of_range",
                format!(
                    "transaction {} output #{idx} value exceeds MAX_MONEY",
                    rtx.txid
                ),
            ));
        }
    }

    if !is_coinbase && rtx.has_all_prevouts() {
        let total_in = rtx.total_input_sats().ok_or_else(|| {
            ApiError::bad_request("value_overflow", "input satoshi sum overflowed u64")
        })?;
        let total_out = rtx.total_output_sats().ok_or_else(|| {
            ApiError::bad_request("value_overflow", "output satoshi sum overflowed u64")
        })?;
        if total_in > max_money || total_out > max_money {
            return Err(ApiError::bad_request(
                "value_out_of_range",
                "transaction satoshi sum exceeds MAX_MONEY",
            ));
        }
        if total_out > total_in {
            return Err(ApiError::bad_request(
                "negative_fee",
                format!("outputs ({total_out} sats) exceed inputs ({total_in} sats): negative fee"),
            ));
        }
    }

    Ok(())
}

fn validate_bundle(txs: &[ResolvedTransaction], network: Network) -> Result<(), ApiError> {
    let mut by_txid: BTreeMap<Txid, &ResolvedTransaction> = BTreeMap::new();
    for rtx in txs {
        validate_resolved_tx(rtx, Some(network))?;
        if by_txid.insert(rtx.txid, rtx).is_some() {
            return Err(ApiError::bad_request(
                "duplicate_bundle_txid",
                format!("trace bundle contains duplicate transaction {}", rtx.txid),
            ));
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
                return Err(ApiError::bad_request(
                    "out_of_bounds_parent_vout",
                    format!(
                        "transaction {} input #{vin} references out-of-bounds parent output {}:{}",
                        rtx.txid, input.outpoint.txid, input.outpoint.vout
                    ),
                ));
            };
            if let Some(ref declared_prevout) = input.prevout
                && declared_prevout != parent_out
            {
                return Err(ApiError::bad_request(
                    "prevout_contradiction",
                    format!(
                        "transaction {} input #{vin} prevout contradicts parent {} output #{}",
                        rtx.txid, parent.txid, input.outpoint.vout
                    ),
                ));
            }
            if let Some(declared_count) = input.parent_output_count
                && declared_count != parent.tx.output.len()
            {
                return Err(ApiError::bad_request(
                    "parent_output_count_contradiction",
                    format!(
                        "transaction {} input #{vin} parent_output_count contradicts parent {}",
                        rtx.txid, parent.txid
                    ),
                ));
            }
        }
    }
    Ok(())
}

fn poll_in_memory_trace<F>(fut: F) -> Result<TraceGraph, ApiError>
where
    F: std::future::Future<Output = Result<TraceGraph, pathfinder_graph::TraceError>>,
{
    let waker = std::task::Waker::noop();
    let mut cx = Context::from_waker(waker);
    let mut pinned = std::pin::pin!(fut);
    match pinned.as_mut().poll(&mut cx) {
        Poll::Ready(Ok(graph)) => Ok(graph),
        Poll::Ready(Err(err)) => Err(ApiError::from_trace(&err)),
        Poll::Pending => Err(ApiError::Internal(
            "offline in-memory trace unexpectedly yielded Pending".to_string(),
        )),
    }
}

fn build_trace_config(
    req: &TraceRequestConfig,
    enforce_public_caps: bool,
) -> Result<TraceConfig, ApiError> {
    let mut cfg = if enforce_public_caps {
        TraceConfig::public_safe()
    } else {
        TraceConfig::sovereign_default()
    };

    let (max_depth_cap, max_nodes_cap, max_edges_cap, max_fanout_cap) = if enforce_public_caps {
        let pub_cfg = TraceConfig::public_safe();
        (
            pub_cfg.max_depth,
            pub_cfg.max_nodes,
            pub_cfg.max_edges,
            pub_cfg.max_hub_fanout,
        )
    } else {
        (
            SERVER_MAX_TRACE_DEPTH,
            SERVER_MAX_TRACE_NODES,
            SERVER_MAX_TRACE_EDGES,
            SERVER_MAX_HUB_FANOUT,
        )
    };

    if req.ssr_bounds || enforce_public_caps {
        cfg.boltzmann = BoltzmannConfig::ssr_safe();
    }
    if let Some(dir) = req.direction {
        cfg.direction = dir;
    }
    if let Some(depth) = req.max_depth {
        if depth > max_depth_cap {
            return Err(ApiError::bad_request(
                "trace_budget_exceeded",
                format!("max_depth ({depth}) exceeds server cap ({max_depth_cap})"),
            ));
        }
        cfg.max_depth = depth;
    }
    if let Some(nodes) = req.max_nodes {
        if nodes == 0 || nodes > max_nodes_cap {
            return Err(ApiError::bad_request(
                "trace_budget_exceeded",
                format!("max_nodes must be between 1 and {max_nodes_cap}"),
            ));
        }
        cfg.max_nodes = nodes;
    }
    if let Some(edges) = req.max_edges {
        if edges > max_edges_cap {
            return Err(ApiError::bad_request(
                "trace_budget_exceeded",
                format!("max_edges ({edges}) exceeds server cap ({max_edges_cap})"),
            ));
        }
        cfg.max_edges = edges;
    }
    if let Some(min_val) = req.min_value_sats {
        cfg.min_value_sats = min_val;
    }
    if let Some(fanout) = req.max_hub_fanout {
        if fanout == 0 || fanout > max_fanout_cap {
            return Err(ApiError::bad_request(
                "trace_budget_exceeded",
                format!("max_hub_fanout must be between 1 and {max_fanout_cap}"),
            ));
        }
        cfg.max_hub_fanout = fanout;
    }
    if let Some(stop_cj) = req.stop_at_coinjoin {
        cfg.stop_at_coinjoin = stop_cj;
    }
    if let Some(follow) = req.follow_policy {
        cfg.follow_policy = follow;
    }
    if let Some(cluster_mode) = req.cluster_mode {
        cfg.cluster_mode = cluster_mode;
    }
    if req.require_full_direction {
        cfg.allow_partial_direction = false;
    }
    if let Some(min_peel) = req.min_peel_chain_len {
        cfg.min_peel_chain_len = min_peel;
    }
    if let Some(audit_nodes) = req.audit_nodes {
        cfg.audit_nodes = audit_nodes;
    }
    cfg.validate().map_err(|e| ApiError::from_trace(&e))?;
    Ok(cfg)
}
