//! Canonical domain types, budgets, stop reasons, and error types for
//! multi-hop Bitcoin UTXO graph tracing.

use std::collections::BTreeMap;

use bitcoin::{Network, OutPoint, ScriptBuf, Txid};
use pathfinder_core::{
    AuditReport, BlockchainError, BoltzmannConfig, Capability, Confidence, DataSourceCapabilities,
    HeuristicId, PrivacyTier, ResolvedTransaction, SCHEMA_VERSION, ScriptClass,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::cluster::Cluster;
use crate::collapse::PeelChainGroup;
use crate::flow::FlowSummary;

/// Starting point for a multi-hop UTXO trace.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum TraceSeed {
    /// Trace from a full transaction (expands all qualifying inputs backward and
    /// all spendable outputs forward).
    Tx {
        /// Seed transaction ID.
        txid: Txid,
    },
    /// Trace from a specific UTXO (`txid:vout`).
    ///
    /// At depth 0, forward traversal queries only this outpoint (avoiding unnecessary
    /// lookups on sibling outputs of large batch transactions), and backward traversal
    /// prioritizes inputs linked to `vout`.
    OutPoint {
        /// Seed outpoint (`txid:vout`).
        outpoint: OutPoint,
    },
}

impl TraceSeed {
    /// Return the underlying seed transaction ID.
    #[must_use]
    pub const fn txid(self) -> Txid {
        match self {
            Self::Tx { txid } => txid,
            Self::OutPoint { outpoint } => outpoint.txid,
        }
    }

    /// Return the specific seed output index when seeded by an [`OutPoint`].
    #[must_use]
    pub const fn vout(self) -> Option<u32> {
        match self {
            Self::Tx { .. } => None,
            Self::OutPoint { outpoint } => Some(outpoint.vout),
        }
    }
}

/// Direction of graph traversal from the seed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TraceDirection {
    /// Trace backward toward funding ancestors (works on Bitcoin Core RPC alone).
    Backward,
    /// Trace forward toward spending descendants (requires `outspend_lookup`).
    Forward,
    /// Trace both backward and forward from the seed.
    Bidirectional,
}

/// Branch expansion policy governing which edges the tracer follows at each hop.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum FollowPolicy {
    /// Follow every qualifying input/output within configured hub, CoinJoin, and dust bounds.
    #[default]
    AllBranches,
    /// Follow only edges whose incident transaction has exact deterministic Boltzmann
    /// linkability (`link_count == combinations`), or trivial 1-in/1-out structure.
    DeterministicOnly,
    /// Follow deterministic edges plus unambiguous top change candidates (useful for
    /// tracking a single wallet's peel chain without expanding into unrelated recipients).
    LikelyChangeAndDeterministic,
}

/// Clustering aggressiveness policy for [`crate::cluster::build_clusters`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum ClusterMode {
    /// Conservative default: merges only non-broken multi-input CIOH spends and
    /// exact `scriptPubKey` reuse. Never guesses change outputs when forming clusters.
    #[default]
    CiohOnly,
    /// Aggressive adversary simulation: additionally merges unambiguous `High` or
    /// `Deterministic` change candidates into the sender's input cluster when CIOH
    /// is not broken.
    CiohAndHighConfidenceChange,
}

/// Deterministic safety, privacy, and compute configuration for graph tracing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct TraceConfig {
    /// Traversal direction (`Backward`, `Forward`, or `Bidirectional`).
    pub direction: TraceDirection,
    /// Maximum hop distance from the seed transaction (`0` fetches and audits only the seed).
    pub max_depth: usize,
    /// Hard cap on total distinct transactions stored in the graph.
    pub max_nodes: usize,
    /// Hard cap on total directed UTXO edges stored in the graph.
    pub max_edges: usize,
    /// Minimum edge value in satoshis to follow (`0` follows all positive-value outputs).
    pub min_value_sats: u64,
    /// Stop expanding through transactions whose input count OR output count exceeds this cap
    /// (protects budgets from exchange batch withdrawals and massive consolidations).
    pub max_hub_fanout: usize,
    /// When `true`, record and audit equal-output CoinJoin transactions but do not
    /// expand past them into unrelated participants.
    pub stop_at_coinjoin: bool,
    /// Which edges to follow at each visited transaction.
    pub follow_policy: FollowPolicy,
    /// Clustering aggressiveness mode.
    pub cluster_mode: ClusterMode,
    /// When `true` and `direction == TraceDirection::Bidirectional`, degrade gracefully
    /// to backward-only with [`TraceWarning::ForwardUnavailable`] if the data source
    /// does not support `outspend_lookup` (such as Bitcoin Core RPC without Electrs/Fulcrum).
    pub allow_partial_direction: bool,
    /// Minimum number of consecutive transactions required to group a linear peel chain.
    pub min_peel_chain_len: usize,
    /// Maximum transactions requested per `get_resolved_transactions_batch` call.
    pub batch_size: usize,
    /// Boltzmann compute budget passed to `pathfinder_core::audit_transaction_with_options`.
    pub boltzmann: BoltzmannConfig,
    /// Run full three-layer privacy audits on every visited transaction (default `true`).
    pub audit_nodes: bool,
}

impl Default for TraceConfig {
    fn default() -> Self {
        Self::sovereign_default()
    }
}

impl TraceConfig {
    /// Conservative preset for public SSR endpoints or third-party Esplora backends.
    #[must_use]
    pub const fn public_safe() -> Self {
        Self {
            direction: TraceDirection::Bidirectional,
            max_depth: 3,
            max_nodes: 40,
            max_edges: 200,
            min_value_sats: 0,
            max_hub_fanout: 20,
            stop_at_coinjoin: true,
            follow_policy: FollowPolicy::AllBranches,
            cluster_mode: ClusterMode::CiohOnly,
            allow_partial_direction: true,
            min_peel_chain_len: 3,
            batch_size: 16,
            boltzmann: BoltzmannConfig::ssr_safe(),
            audit_nodes: true,
        }
    }

    /// Standard preset for local CLI, Sovereign Node (Start9 / Umbrel), and browser WASM.
    #[must_use]
    pub const fn sovereign_default() -> Self {
        Self {
            direction: TraceDirection::Bidirectional,
            max_depth: 6,
            max_nodes: 300,
            max_edges: 1_500,
            min_value_sats: 0,
            max_hub_fanout: 25,
            stop_at_coinjoin: true,
            follow_policy: FollowPolicy::AllBranches,
            cluster_mode: ClusterMode::CiohOnly,
            allow_partial_direction: true,
            min_peel_chain_len: 3,
            batch_size: 32,
            boltzmann: BoltzmannConfig::cli_and_wasm(),
            audit_nodes: true,
        }
    }

    /// Validate configuration invariants before starting a trace.
    pub fn validate(&self) -> Result<(), TraceError> {
        if self.max_nodes == 0 {
            return Err(TraceError::InvalidConfig(
                "max_nodes must be at least 1".to_string(),
            ));
        }
        if self.batch_size == 0 {
            return Err(TraceError::InvalidConfig(
                "batch_size must be at least 1".to_string(),
            ));
        }
        if self.max_hub_fanout == 0 {
            return Err(TraceError::InvalidConfig(
                "max_hub_fanout must be at least 1".to_string(),
            ));
        }
        if self.min_peel_chain_len < 2 {
            return Err(TraceError::InvalidConfig(
                "min_peel_chain_len must be at least 2".to_string(),
            ));
        }
        Ok(())
    }
}

/// Explicit reason why a branch or transaction stopped expanding.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
#[non_exhaustive]
pub enum TerminalReason {
    /// Reached a coinbase transaction (newly minted supply).
    Coinbase,
    /// Output is currently unspent in the UTXO set.
    Unspent,
    /// Output script is provably unspendable (`OP_RETURN` or `P2A`), so outspend lookup was skipped.
    Unspendable {
        /// Classified output script class.
        script_class: ScriptClass,
    },
    /// Reached configured `max_depth`.
    MaxDepth,
    /// Reached configured `max_nodes` budget.
    NodeBudgetExceeded,
    /// Reached configured `max_edges` budget.
    EdgeBudgetExceeded,
    /// Cancelled cleanly by [`TraceObserver::should_cancel`].
    Cancelled,
    /// Branch output value fell below configured `min_value_sats`.
    BelowMinValue {
        /// Output value in satoshis.
        value_sats: u64,
        /// Configured minimum threshold in satoshis.
        threshold_sats: u64,
    },
    /// Transaction exceeded `max_hub_fanout` (exchange batch or large consolidation).
    HighFanoutHub {
        /// Transaction input count.
        inputs: usize,
        /// Transaction output count.
        outputs: usize,
    },
    /// Stopped at an equal-output CoinJoin barrier rather than linking unrelated participants.
    CoinJoinBarrier {
        /// Triggering privacy-preserving heuristic.
        heuristic: HeuristicId,
        /// Computed or partial Boltzmann entropy in bits, if available.
        entropy_bits: Option<f64>,
    },
    /// Branch skipped under configured [`FollowPolicy`].
    FilteredByFollowPolicy,
    /// Backend could not supply this branch (`NotFound`, `UnsupportedCapability`, or transport error).
    MissingData {
        /// Human-readable error detail.
        reason: String,
    },
}

/// Recorded terminus on a specific transaction input or output.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BranchTerminus {
    /// Transaction owning this stopped branch.
    pub txid: Txid,
    /// Direction in which expansion stopped (`Backward` for an input, `Forward` for an output).
    pub direction: TraceDirection,
    /// Input index (`vin`) when `Backward`, or output index (`vout`) when `Forward`.
    pub index: u32,
    /// Referenced outpoint, if applicable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outpoint: Option<OutPoint>,
    /// Branch value in satoshis, if known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value_sats: Option<u64>,
    /// Explicit reason expansion halted here.
    pub reason: TerminalReason,
}

/// Positional role of a transaction relative to the trace seed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NodeRole {
    /// The starting seed transaction.
    Seed,
    /// Reached via backward traversal from the seed.
    Ancestor,
    /// Reached via forward traversal from the seed.
    Descendant,
    /// Reached via both backward and forward paths (possible in diamond graphs).
    Both,
}

/// One transaction vertex in a [`TraceGraph`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GraphNode {
    /// Transaction ID.
    pub txid: Txid,
    /// Minimum hop count from the seed transaction (`0` for the seed).
    pub depth: usize,
    /// Role relative to the seed.
    pub role: NodeRole,
    /// Resolved transaction payload (consensus tx + resolved prevouts + status).
    pub tx: ResolvedTransaction,
    /// Full three-layer privacy audit when `TraceConfig::audit_nodes` is `true`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub audit: Option<AuditReport>,
    /// `true` when this node exceeded `max_hub_fanout`.
    pub is_hub: bool,
    /// `true` when this node was classified as a CoinJoin expansion barrier.
    pub is_coinjoin_barrier: bool,
    /// Optional local label resolved strictly via [`pathfinder_core::LabelProvider`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_label: Option<String>,
    /// Explicit reasons why specific branches on this node did not expand further.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub termini: Vec<BranchTerminus>,
}

/// Exact Boltzmann-grounded linkability classification for an edge through an incident transaction.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum EdgeLinkability {
    /// Exact integer `link_count == combinations` (100% unavoidable structural link),
    /// or trivial single-input / single-output flow.
    Deterministic,
    /// Non-zero, non-deterministic Boltzmann linkability probability in `(0.0, 1.0)`.
    Probabilistic {
        /// Maximum linkability probability linking this edge across the incident transaction.
        probability: f64,
    },
    /// Incident transaction is a CoinJoin / Stonewall / truncated high-ambiguity barrier.
    AmbiguousBarrier,
    /// Linkability could not be evaluated (e.g., coinbase, missing prevouts, or audits disabled).
    Unknown,
}

/// Directed UTXO edge connecting `outpoint` (`funding_txid:vout`) to `spending_txid:spending_vin`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GraphEdge {
    /// Funded output (`txid:vout`).
    pub outpoint: OutPoint,
    /// Transaction spending `outpoint`.
    pub spending_txid: Txid,
    /// Input index within `spending_txid`.
    pub spending_vin: u32,
    /// Output value in satoshis.
    pub value_sats: u64,
    /// Script classification of the spent output.
    pub script_class: ScriptClass,
    /// Exact `scriptPubKey` of the spent output.
    pub script_pubkey: ScriptBuf,
    /// Whether the funding transaction's `ChangeAssessment` identified `outpoint.vout` as
    /// its top change candidate without conflicting signals.
    pub is_change_candidate: bool,
    /// Confidence of the change assessment on `outpoint.vout`, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub change_confidence: Option<Confidence>,
    /// Linkability of `outpoint.vout` to inputs inside its funding transaction.
    pub backward_linkability: EdgeLinkability,
    /// Linkability of `spending_vin` to outputs inside its spending transaction.
    pub forward_linkability: EdgeLinkability,
    /// Optional local label for `outpoint` or its address (never sent over the network).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_label: Option<String>,
}

/// Non-fatal operational or capability warning recorded during a trace.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
#[non_exhaustive]
pub enum TraceWarning {
    /// Forward traversal skipped because backend lacks `outspend_lookup`.
    ForwardUnavailable {
        /// Human-readable guidance (e.g., connect Electrs/Fulcrum/Esplora).
        detail: String,
    },
    /// Fetching a non-seed transaction failed; graph contains partial results.
    BranchFetchFailed {
        /// Failed transaction ID.
        txid: Txid,
        /// Direction in which the branch was being expanded.
        direction: TraceDirection,
        /// Error detail.
        detail: String,
    },
    /// Outspend lookup failed on a transaction; forward branches from it were marked missing.
    OutspendFetchFailed {
        /// Transaction whose outspends could not be resolved.
        txid: Txid,
        /// Error detail.
        detail: String,
    },
    /// Chain tip height lookup failed (anti-fee-sniping locktime context unavailable for mempool txs).
    TipHeightUnavailable {
        /// Error detail.
        detail: String,
    },
    /// Traversal halted early due to configured budget or cancellation.
    Truncated {
        /// Explanation of which limit stopped traversal.
        reason: String,
    },
}

/// Top-level completion status of the traversal loop.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TraceStopReason {
    /// All reachable branches within `max_depth` and stop rules were exhausted.
    Complete,
    /// Stopped early after hitting `TraceConfig::max_nodes`.
    NodeBudgetReached,
    /// Stopped early after hitting `TraceConfig::max_edges`.
    EdgeBudgetReached,
    /// Stopped early because [`TraceObserver::should_cancel`] returned `true`.
    Cancelled,
}

/// Quantitative counters collected during a trace.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TraceStats {
    /// Total distinct transactions stored in [`TraceGraph::nodes`].
    pub nodes_visited: usize,
    /// Total directed UTXO edges stored in [`TraceGraph::edges`].
    pub edges_recorded: usize,
    /// Deepest hop distance reached from the seed.
    pub max_depth_reached: usize,
    /// Number of transaction batch requests issued to the data source.
    pub tx_batches_fetched: usize,
    /// Number of outspend queries issued to the data source.
    pub outspend_queries: usize,
    /// Number of nodes halted due to `max_hub_fanout`.
    pub hubs_stopped: usize,
    /// Number of nodes halted due to `stop_at_coinjoin`.
    pub coinjoin_barriers_stopped: usize,
    /// Number of non-seed branches that failed to fetch.
    pub missing_branches: usize,
    /// Number of branches pruned by `min_value_sats`.
    pub dust_branches_pruned: usize,
    /// Why the traversal loop terminated.
    pub stop_reason: TraceStopReason,
}

/// Backend provenance and schema metadata embedded on every [`TraceGraph`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TraceMetadata {
    /// JSON schema version (`SCHEMA_VERSION`).
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,
    /// Bitcoin network served by the data source.
    pub network: Network,
    /// Backend identifier reported by [`pathfinder_core::BlockchainDataSource::backend_name`].
    pub backend_name: String,
    /// Privacy tier reported by [`pathfinder_core::BlockchainDataSource::privacy_tier`].
    pub privacy_tier: PrivacyTier,
    /// Capabilities advertised by the data source.
    pub capabilities: DataSourceCapabilities,
    /// Best chain tip height observed at trace start, if reachable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tip_height: Option<u32>,
}

const fn default_schema_version() -> u32 {
    SCHEMA_VERSION
}

/// Runtime-agnostic progress snapshot emitted to [`TraceObserver`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct TraceProgress {
    /// Current BFS wave depth being processed.
    pub current_depth: usize,
    /// Distinct transactions currently recorded.
    pub nodes_visited: usize,
    /// Distinct directed edges currently recorded.
    pub edges_recorded: usize,
    /// Number of candidate transactions queued for the next wave.
    pub frontier_size: usize,
}

/// Marker supertrait requiring `Send` on native multi-threaded targets so `trace_with_observer`
/// futures can run inside multi-threaded executors (`tokio::spawn`, Axum handlers), while allowing
/// single-threaded `!Send` observers (such as JS callbacks) on `wasm32`.
#[cfg(not(target_arch = "wasm32"))]
pub trait MaybeSend: Send {}

#[cfg(not(target_arch = "wasm32"))]
impl<T: Send + ?Sized> MaybeSend for T {}

/// Marker supertrait allowing single-threaded `!Send` observers on `wasm32`.
#[cfg(target_arch = "wasm32")]
pub trait MaybeSend {}

#[cfg(target_arch = "wasm32")]
impl<T: ?Sized> MaybeSend for T {}

/// Runtime-agnostic progress and cancellation observer (works identically on native and `wasm32`).
pub trait TraceObserver: MaybeSend {
    /// Called at the start of each BFS wave and batch chunk.
    fn on_progress(&mut self, _progress: &TraceProgress) {}

    /// Return `true` to cancel traversal cleanly at the next wave or batch boundary.
    fn should_cancel(&self) -> bool {
        false
    }
}

/// Default no-op [`TraceObserver`] that never cancels.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopObserver;

impl TraceObserver for NoopObserver {}

/// Fatal errors preventing a trace from starting or loading its seed.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum TraceError {
    /// Caller supplied an invalid [`TraceConfig`].
    #[error("invalid trace configuration: {0}")]
    InvalidConfig(String),
    /// Data source lacks a mandatory capability for the requested trace direction.
    #[error("unsupported capability ({capability:?}): {detail}")]
    UnsupportedCapability {
        /// Missing capability identifier.
        capability: Capability,
        /// Actionable explanation for the caller.
        detail: &'static str,
    },
    /// Seed [`OutPoint`] referenced a `vout` outside the seed transaction's outputs.
    #[error("seed outpoint {outpoint} out of bounds (transaction has {output_count} outputs)")]
    InvalidSeedOutpoint {
        /// Invalid seed outpoint.
        outpoint: OutPoint,
        /// Number of outputs on the seed transaction.
        output_count: usize,
    },
    /// Loading the seed transaction failed.
    #[error("failed to fetch seed transaction: {0}")]
    SeedFetchFailed(#[from] BlockchainError),
}

/// Complete, lossless, deterministically ordered result of a multi-hop UTXO trace.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TraceGraph {
    /// Backend provenance, network, privacy tier, and schema version.
    pub metadata: TraceMetadata,
    /// Starting seed (`Tx` or `OutPoint`).
    pub seed: TraceSeed,
    /// Effective configuration used for this trace.
    pub config: TraceConfig,
    /// All visited transactions keyed deterministically by [`Txid`].
    pub nodes: BTreeMap<Txid, GraphNode>,
    /// All directed UTXO edges sorted deterministically by `(outpoint.txid, outpoint.vout, spending_txid, spending_vin)`.
    pub edges: Vec<GraphEdge>,
    /// Deterministic heuristic-gated script clusters across the traced graph.
    pub clusters: Vec<Cluster>,
    /// Boltzmann-grounded multi-hop lineage & exposure summary from the seed.
    pub flow: FlowSummary,
    /// Detected linear peel chains suitable for UI collapse.
    pub peel_chains: Vec<PeelChainGroup>,
    /// Non-fatal capability, truncation, or branch-fetch warnings.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<TraceWarning>,
    /// Quantitative execution metrics.
    pub stats: TraceStats,
}
