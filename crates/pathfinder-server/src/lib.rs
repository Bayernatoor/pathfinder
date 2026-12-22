//! `pathfinder-server`: sovereign-first local/node Axum HTTP and Server-Sent Events (SSE)
//! server uniting [`pathfinder_core`], [`pathfinder_graph`], and [`pathfinder_net`].
//!
//! Designed to run locally on `127.0.0.1` or behind a personal Bitcoin node reverse proxy
//! (such as Start9 or Umbrel) with `#![forbid(unsafe_code)]`, zero panics in production
//! handlers, anti-DNS-rebinding `Host` allowlists, strict non-wildcard `Origin` checks,
//! optional constant-time Bearer token authentication, bounded concurrency semaphores, and
//! client-disconnect-aware SSE trace cancellation.

#![forbid(unsafe_code)]
#![cfg_attr(test, allow(clippy::expect_used, clippy::unwrap_used, clippy::panic))]

pub mod backend;
pub mod config;
pub mod error;
pub mod routes;
pub mod security;
pub mod state;
pub mod ui;

pub use backend::{BackendHealthSnapshot, ServerBackend};
pub use config::{
    BackendArgs, DEFAULT_MAX_BODY_BYTES, DEFAULT_MAX_CONCURRENT_AUDITS,
    DEFAULT_MAX_CONCURRENT_TRACES, MAX_ALLOWED_BODY_BYTES, SERVER_MAX_BIP329_RECORDS,
    SERVER_MAX_BUNDLE_TXS, SERVER_MAX_CONSOLIDATION_INPUTS, SERVER_MAX_HUB_FANOUT,
    SERVER_MAX_PLAN_UTXOS, SERVER_MAX_TRACE_DEPTH, SERVER_MAX_TRACE_EDGES, SERVER_MAX_TRACE_NODES,
    SERVER_MAX_TX_IO_TOTAL, SERVER_MAX_TX_WEIGHT_WU, ServerArgs, ServerLimits, ServerNetwork,
};
pub use error::{ApiError, ErrorDetail, ErrorEnvelope, sanitize_error_text};
pub use routes::{
    AuditOutputFormat, AuditRequest, HealthResponse, PlanRequest, PlanResponse, PsbtBinaryQuery,
    PsbtRequest, TraceOutputFormat, TraceRequest, TraceRequestConfig, build_router,
};
pub use security::SecurityPolicy;
pub use state::AppState;
