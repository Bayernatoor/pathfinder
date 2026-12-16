//! `pathfinder-graph`: pure-Rust, runtime-agnostic bounded Bitcoin UTXO graph tracer,
//! Boltzmann-grounded multi-hop lineage analyzer, CIOH-gated script clustering engine,
//! and peel-chain summarizer.
//!
//! Depends only on [`pathfinder_core`] (zero `tokio`, zero networking, zero wall-clock
//! timing dependencies) and compiles identically on native targets and
//! `wasm32-unknown-unknown` with `#![forbid(unsafe_code)]`.

#![forbid(unsafe_code)]
#![cfg_attr(test, allow(clippy::expect_used, clippy::unwrap_used, clippy::panic))]

pub mod cluster;
pub mod collapse;
pub mod export;
pub mod flow;
pub mod memory_source;
pub mod model;
pub mod tracer;

pub use cluster::{
    Cluster, ClusterMergeEvidence, ClusterMergeReason, build_clusters, cluster_id_for_script,
};
pub use collapse::{
    CollapsedEdge, CollapsedGraph, CollapsedNode, PeelChainGroup, PeeledOutput,
    build_collapsed_graph, detect_peel_chains,
};
pub use export::{
    DotExportOptions, MermaidExportOptions, collapsed_graph_to_json, trace_edges_to_csv,
    trace_graph_to_dot, trace_graph_to_json, trace_graph_to_mermaid,
};
pub use flow::{
    FlowSummary, LineageReach, PathLinkClass, ReachableLabel, RetroactiveRisk, analyze_flow,
};
pub use memory_source::InMemoryDataSource;
pub use model::{
    BranchTerminus, ClusterMode, EdgeLinkability, FollowPolicy, GraphEdge, GraphNode, NodeRole,
    NoopObserver, TerminalReason, TraceConfig, TraceDirection, TraceError, TraceGraph,
    TraceMetadata, TraceObserver, TraceProgress, TraceSeed, TraceStats, TraceStopReason,
    TraceWarning,
};
pub use tracer::{trace, trace_with_observer};
