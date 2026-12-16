//! Command-line argument definitions and canonical parsers for `pathfinder`.

use std::fmt;
use std::path::PathBuf;
use std::str::FromStr;

use bitcoin::{Network, OutPoint, Txid};
use clap::{Args, Parser, Subcommand, ValueEnum};
use pathfinder_core::ScriptClass;
use pathfinder_graph::{ClusterMode, FollowPolicy, TraceDirection, TraceSeed};
use pathfinder_net::redact_url;

/// Sovereign-first Bitcoin privacy auditor, UTXO tracer, PSBT pre-flight checker,
/// and BIP-329 consolidation planner.
#[derive(Debug, Parser)]
#[command(name = "pathfinder", version, about, propagate_version = true)]
pub struct Cli {
    /// Disable ANSI color output (also honors the `NO_COLOR` environment variable).
    #[arg(long, global = true)]
    pub no_color: bool,

    /// Subcommand to execute.
    #[command(subcommand)]
    pub command: Command,
}

/// Top-level CLI subcommands.
#[derive(Debug, Subcommand)]
pub enum Command {
    /// Probe the configured blockchain backend, capabilities, tip height, and privacy tier.
    Health(HealthArgs),
    /// Run a three-layer privacy audit (Boltzmann + 14 heuristics + verdict) on a transaction.
    Audit(AuditArgs),
    /// Run a bounded multi-hop UTXO trace with clustering, flow lineage, and peel-chain collapse.
    Trace(TraceArgs),
    /// Inspect an unsigned or partially-signed BIP-174 PSBT completely offline before broadcast.
    Psbt(PsbtArgs),
    /// Inspect BIP-329 on-chain Privacy Islands or simulate a UTXO consolidation offline.
    Plan(PlanArgs),
}

/// Shared blockchain data-source connection arguments (flags or `PATHFINDER_*` env vars).
///
/// Passing both `--rpc-url` and `--electrum` (or `--esplora`) automatically constructs
/// a `CompositeDataSource` pairing fast local Core RPC with a spend-index backend.
/// Passwords are never accepted as CLI flags; use `--rpc-cookie`, `--rpc-pass-file`,
/// or the `PATHFINDER_RPC_PASS` environment variable.
#[derive(Clone, Args)]
pub struct BackendArgs {
    /// Bitcoin Core JSON-RPC URL (e.g., `http://127.0.0.1:8332`).
    #[arg(long, env = "PATHFINDER_RPC_URL", hide_env_values = true)]
    pub rpc_url: Option<String>,

    /// Path to Bitcoin Core `.cookie` authentication file (auto-reloaded on HTTP 401).
    #[arg(long, env = "PATHFINDER_RPC_COOKIE")]
    pub rpc_cookie: Option<PathBuf>,

    /// Bitcoin Core `rpcuser` (pair with `--rpc-pass-file` or `PATHFINDER_RPC_PASS` env var).
    #[arg(long, env = "PATHFINDER_RPC_USER")]
    pub rpc_user: Option<String>,

    /// File containing the Bitcoin Core `rpcpassword` (single line, trimmed; alternatively set `PATHFINDER_RPC_PASS` env var).
    #[arg(long, env = "PATHFINDER_RPC_PASS_FILE")]
    pub rpc_pass_file: Option<PathBuf>,

    /// Electrs / Fulcrum / ElectrumX endpoint as `host:port` (e.g., `127.0.0.1:50001`).
    #[arg(long, env = "PATHFINDER_ELECTRUM", hide_env_values = true)]
    pub electrum: Option<String>,

    /// Enable TLS (`rustls`) for the Electrum connection (typically port `50002`).
    #[arg(long, env = "PATHFINDER_ELECTRUM_TLS")]
    pub electrum_tls: bool,

    /// Custom PEM root CA certificate file for Electrum TLS or HTTPS RPC/Esplora.
    #[arg(long, env = "PATHFINDER_TLS_CA")]
    pub tls_ca: Option<PathBuf>,

    /// Pin exact leaf certificate SHA-256 digest (64 hex chars) for self-signed Fulcrum/TLS servers.
    #[arg(long, env = "PATHFINDER_TLS_PIN_SHA256")]
    pub tls_pin_sha256: Option<String>,

    /// Esplora / mempool.space REST base URL (e.g., `http://127.0.0.1:3000` or `https://mempool.space/api`).
    #[arg(long, env = "PATHFINDER_ESPLORA", hide_env_values = true)]
    pub esplora: Option<String>,

    /// Mark an `.onion` or SOCKS5-tunneled Esplora endpoint as self-hosted (`SelfHostedTor`) instead of `PublicThirdParty`.
    #[arg(long, env = "PATHFINDER_ESPLORA_SELF_HOSTED")]
    pub esplora_self_hosted: bool,

    /// Optional SOCKS5 proxy `host:port` (e.g., `127.0.0.1:9050`; required for `.onion` endpoints).
    #[arg(long, env = "PATHFINDER_SOCKS5", hide_env_values = true)]
    pub socks5: Option<String>,

    /// Also route local/LAN (`SovereignLocal`) endpoints through `--socks5` (for SSH `-D` tunnels).
    /// By default, `--socks5` applies only to `.onion` and public endpoints so mixed LAN Core + Tor Electrs stacks work seamlessly.
    #[arg(long, env = "PATHFINDER_SOCKS5_LOCAL")]
    pub socks5_local: bool,

    /// Bitcoin network.
    #[arg(long, value_enum, default_value_t = CliNetwork::Mainnet, env = "PATHFINDER_NETWORK")]
    pub network: CliNetwork,

    /// Disable the in-memory `CachingDataSource` wrapper.
    #[arg(long)]
    pub no_cache: bool,

    /// Per-request network timeout in seconds.
    #[arg(long, default_value_t = 30)]
    pub timeout_secs: u64,
}

impl fmt::Debug for BackendArgs {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BackendArgs")
            .field("rpc_url", &self.rpc_url.as_deref().map(redact_url))
            .field("rpc_cookie", &self.rpc_cookie)
            .field("rpc_user", &self.rpc_user)
            .field("rpc_pass_file", &self.rpc_pass_file)
            .field("electrum", &self.electrum)
            .field("electrum_tls", &self.electrum_tls)
            .field("tls_ca", &self.tls_ca)
            .field(
                "tls_pin_sha256",
                &self.tls_pin_sha256.as_ref().map(|_| "[SET]"),
            )
            .field("esplora", &self.esplora.as_deref().map(redact_url))
            .field("esplora_self_hosted", &self.esplora_self_hosted)
            .field(
                "socks5",
                &self.socks5.as_deref().map(|s| {
                    if s.contains("://") {
                        redact_url(s)
                    } else {
                        redact_url(&format!("socks5h://{s}"))
                    }
                }),
            )
            .field("socks5_local", &self.socks5_local)
            .field("network", &self.network)
            .field("no_cache", &self.no_cache)
            .field("timeout_secs", &self.timeout_secs)
            .finish()
    }
}

impl BackendArgs {
    /// Returns `true` when at least one online backend endpoint was configured.
    #[must_use]
    pub fn has_any_backend(&self) -> bool {
        self.rpc_url.is_some() || self.electrum.is_some() || self.esplora.is_some()
    }
}

/// Supported Bitcoin networks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum CliNetwork {
    /// Bitcoin mainnet (`bc1...`).
    Mainnet,
    /// Signet (`tb1...`).
    Signet,
    /// Testnet3 (`tb1...`).
    Testnet,
    /// Local regtest (`bcrt1...`).
    Regtest,
}

impl From<CliNetwork> for Network {
    fn from(val: CliNetwork) -> Self {
        match val {
            CliNetwork::Mainnet => Self::Bitcoin,
            CliNetwork::Signet => Self::Signet,
            CliNetwork::Testnet => Self::Testnet,
            CliNetwork::Regtest => Self::Regtest,
        }
    }
}

/// Output format for `health` and `plan`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum SimpleFormat {
    /// Human-readable terminal summary.
    Text,
    /// Pretty-printed JSON.
    Json,
}

/// Output format for `audit` and `psbt`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum AuditFormat {
    /// Human-readable three-layer privacy report.
    Text,
    /// Pretty-printed `AuditReport` JSON.
    Json,
    /// RFC-4180 formula-safe findings CSV (with caveats).
    Csv,
    /// Graphviz DOT Boltzmann linkability graph.
    Dot,
}

/// Output format for `trace`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum TraceFormat {
    /// Human-readable trace summary (lineage, clusters, peel chains, warnings).
    Text,
    /// Pretty-printed `TraceGraph` JSON (or `CollapsedGraph` when `--collapsed`).
    Json,
    /// RFC-4180 formula-safe directed edge list CSV.
    Csv,
    /// Graphviz DOT graph (supports `--collapsed`).
    Dot,
    /// Mermaid `flowchart LR` Markdown snippet (supports `--collapsed`).
    Mermaid,
}

/// Direction CLI enum mapping to [`TraceDirection`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum CliTraceDirection {
    /// Trace backward toward ancestors (works on Core RPC alone).
    Backward,
    /// Trace forward toward descendants (requires Electrs, Fulcrum, or Esplora).
    Forward,
    /// Trace both directions (degrades gracefully to backward on Core-only nodes).
    Bidirectional,
}

impl From<CliTraceDirection> for TraceDirection {
    fn from(val: CliTraceDirection) -> Self {
        match val {
            CliTraceDirection::Backward => Self::Backward,
            CliTraceDirection::Forward => Self::Forward,
            CliTraceDirection::Bidirectional => Self::Bidirectional,
        }
    }
}

/// Follow-policy CLI enum mapping to [`FollowPolicy`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum CliFollowPolicy {
    /// Follow all qualifying branches within configured budgets.
    All,
    /// Follow only exact deterministic Boltzmann links (`link_count == combinations`).
    Deterministic,
    /// Follow deterministic links plus unambiguous change candidates.
    Change,
}

impl From<CliFollowPolicy> for FollowPolicy {
    fn from(val: CliFollowPolicy) -> Self {
        match val {
            CliFollowPolicy::All => Self::AllBranches,
            CliFollowPolicy::Deterministic => Self::DeterministicOnly,
            CliFollowPolicy::Change => Self::LikelyChangeAndDeterministic,
        }
    }
}

/// Clustering aggressiveness CLI enum mapping to [`ClusterMode`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum CliClusterMode {
    /// Conservative default: non-broken multi-input CIOH and exact address reuse only.
    Cioh,
    /// Aggressive adversary view: also fold high-confidence change outputs into input clusters.
    CiohChange,
}

impl From<CliClusterMode> for ClusterMode {
    fn from(val: CliClusterMode) -> Self {
        match val {
            CliClusterMode::Cioh => Self::CiohOnly,
            CliClusterMode::CiohChange => Self::CiohAndHighConfidenceChange,
        }
    }
}

/// Preset budget profile for `trace`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum TracePreset {
    /// Local CLI / sovereign node defaults (`depth=6, nodes=300, edges=1500`).
    Sovereign,
    /// Tighter bounds for public endpoints (`depth=3, nodes=40, edges=200`).
    Public,
}

/// Destination script class for `plan` consolidation simulation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum CliDestScript {
    /// Native SegWit v0 (`bc1q...`).
    P2wpkh,
    /// SegWit v1 Taproot (`bc1p...`).
    P2tr,
    /// Nested SegWit (`3...`).
    P2sh,
    /// Legacy (`1...`).
    P2pkh,
    /// Native SegWit v0 script hash (`bc1q...` 32B).
    P2wsh,
}

impl From<CliDestScript> for ScriptClass {
    fn from(val: CliDestScript) -> Self {
        match val {
            CliDestScript::P2wpkh => Self::P2wpkh,
            CliDestScript::P2tr => Self::P2tr,
            CliDestScript::P2sh => Self::P2sh,
            CliDestScript::P2pkh => Self::P2pkh,
            CliDestScript::P2wsh => Self::P2wsh,
        }
    }
}

/// Arguments for `pathfinder health`.
#[derive(Debug, Args)]
pub struct HealthArgs {
    /// Backend connection configuration.
    #[command(flatten)]
    pub backend: BackendArgs,

    /// Output format.
    #[arg(long, value_enum, default_value_t = SimpleFormat::Text)]
    pub format: SimpleFormat,

    /// Write output to file instead of stdout.
    #[arg(long)]
    pub out: Option<PathBuf>,
}

/// Arguments for `pathfinder audit`.
#[derive(Debug, Args)]
pub struct AuditArgs {
    /// Transaction ID to fetch and audit from the configured backend (omit when using `--hex` or `--file`).
    pub txid: Option<String>,

    /// Audit raw consensus transaction hex completely offline (no backend required).
    #[arg(long, conflicts_with_all = ["txid", "file"])]
    pub hex: Option<String>,

    /// Read raw transaction hex (or `ResolvedTransaction` JSON) from a local file or `-` for stdin.
    #[arg(long, conflicts_with_all = ["txid", "hex"])]
    pub file: Option<PathBuf>,

    /// Optional JSON file supplying aligned input prevouts (`Vec<Option<TxOut>>`) for offline `--hex`/`--file` audits.
    #[arg(long, conflicts_with = "txid")]
    pub prevouts: Option<PathBuf>,

    /// Output format.
    #[arg(long, value_enum, default_value_t = AuditFormat::Text)]
    pub format: AuditFormat,

    /// Write output to file instead of stdout.
    #[arg(long)]
    pub out: Option<PathBuf>,

    /// Use tighter SSR-safe Boltzmann compute bounds instead of default CLI bounds.
    #[arg(long)]
    pub ssr_bounds: bool,

    /// Backend connection configuration (used for online `<TXID>` lookups).
    #[command(flatten)]
    pub backend: BackendArgs,
}

/// Arguments for `pathfinder psbt`.
#[derive(Debug, Args)]
pub struct PsbtArgs {
    /// Path to a Base64, hex, or binary BIP-174 PSBT file, or `-` to read from stdin.
    pub input: PathBuf,

    /// Bitcoin network (used for BIP-32 coin-type and address verification).
    #[arg(long, value_enum, default_value_t = CliNetwork::Mainnet, env = "PATHFINDER_NETWORK")]
    pub network: CliNetwork,

    /// Output format.
    #[arg(long, value_enum, default_value_t = AuditFormat::Text)]
    pub format: AuditFormat,

    /// Write output to file instead of stdout.
    #[arg(long)]
    pub out: Option<PathBuf>,

    /// Use tighter SSR-safe Boltzmann compute bounds instead of default CLI bounds.
    #[arg(long)]
    pub ssr_bounds: bool,
}

/// Arguments for `pathfinder plan`.
#[derive(Debug, Args)]
pub struct PlanArgs {
    /// Path to a JSON array of `WalletUtxo` objects (local offline inventory).
    #[arg(long)]
    pub utxos: PathBuf,

    /// Optional BIP-329 JSONL wallet label file applied strictly locally.
    #[arg(long)]
    pub bip329: Option<PathBuf>,

    /// Comma-separated outpoints (`txid:vout,txid:vout`) to simulate consolidating.
    /// Omit to inspect discovered on-chain Privacy Islands without simulating a spend.
    #[arg(long, value_delimiter = ',')]
    pub select: Vec<String>,

    /// Target consolidation fee rate in sat/vB (used when `--select` is given).
    #[arg(long, default_value_t = 5.0)]
    pub fee_rate: f64,

    /// Expected future high-fee environment in sat/vB for fee-savings estimation.
    #[arg(long, default_value_t = 50.0)]
    pub future_fee_rate: f64,

    /// Destination output script class for the simulated consolidation.
    #[arg(long, value_enum, default_value_t = CliDestScript::P2wpkh)]
    pub dest_script: CliDestScript,

    /// Bitcoin network.
    #[arg(long, value_enum, default_value_t = CliNetwork::Mainnet, env = "PATHFINDER_NETWORK")]
    pub network: CliNetwork,

    /// Output format.
    #[arg(long, value_enum, default_value_t = SimpleFormat::Text)]
    pub format: SimpleFormat,

    /// Write output to file instead of stdout.
    #[arg(long)]
    pub out: Option<PathBuf>,
}

/// Arguments for `pathfinder trace`.
#[derive(Debug, Args)]
pub struct TraceArgs {
    /// Starting seed: either `<txid>` or `<txid>:<vout>`.
    pub seed: String,

    /// Trace against an offline JSON bundle (`Vec<ResolvedTransaction>`) with zero network calls.
    #[arg(long)]
    pub bundle: Option<PathBuf>,

    /// Preset trace budgets (`sovereign` or `public`). When omitted, auto-selects `public` on
    /// `PublicThirdParty` backends and `sovereign` on sovereign/offline backends.
    #[arg(long, value_enum)]
    pub preset: Option<TracePreset>,

    /// Traversal direction.
    #[arg(long, value_enum, default_value_t = CliTraceDirection::Bidirectional)]
    pub direction: CliTraceDirection,

    /// Maximum hop depth from the seed transaction.
    #[arg(long)]
    pub depth: Option<usize>,

    /// Hard cap on distinct visited transactions.
    #[arg(long)]
    pub max_nodes: Option<usize>,

    /// Hard cap on distinct directed UTXO edges.
    #[arg(long)]
    pub max_edges: Option<usize>,

    /// Skip branches whose value is strictly below this threshold (satoshis).
    #[arg(long)]
    pub min_value: Option<u64>,

    /// Stop expanding through transactions exceeding this input or output fanout.
    #[arg(long)]
    pub max_hub_fanout: Option<usize>,

    /// Continue expanding past detected equal-output CoinJoin transactions.
    #[arg(long)]
    pub no_stop_coinjoin: bool,

    /// Branch follow policy.
    #[arg(long, value_enum, default_value_t = CliFollowPolicy::All)]
    pub follow: CliFollowPolicy,

    /// Script clustering aggressiveness.
    #[arg(long, value_enum, default_value_t = CliClusterMode::Cioh)]
    pub cluster_mode: CliClusterMode,

    /// Fail instead of degrading gracefully when `bidirectional` runs on a Core-only node.
    #[arg(long)]
    pub require_full_direction: bool,

    /// Skip per-node Boltzmann/heuristic audits for faster structural-only tracing.
    #[arg(long)]
    pub no_audit_nodes: bool,

    /// Optional local BIP-329 JSONL file to annotate nodes, edges, clusters, and lineage locally.
    #[arg(long)]
    pub labels: Option<PathBuf>,

    /// Render collapsed peel-chain super-nodes (applies to `json`, `dot`, and `mermaid`).
    #[arg(long)]
    pub collapsed: bool,

    /// Output format.
    #[arg(long, value_enum, default_value_t = TraceFormat::Text)]
    pub format: TraceFormat,

    /// Write output to file instead of stdout.
    #[arg(long)]
    pub out: Option<PathBuf>,

    /// Suppress stderr progress updates during multi-hop tracing.
    #[arg(long)]
    pub quiet: bool,

    /// Backend connection configuration (used when `--bundle` is not set).
    #[command(flatten)]
    pub backend: BackendArgs,
}

/// Parse either `<txid>` or `<txid>:<vout>` into a [`TraceSeed`].
pub fn parse_trace_seed(raw: &str) -> Result<TraceSeed, String> {
    let trimmed = raw.trim();
    if let Some((tx_part, vout_part)) = trimmed.split_once(':') {
        let txid = Txid::from_str(tx_part)
            .map_err(|e| format!("invalid txid in seed '{trimmed}': {e}"))?;
        let vout = vout_part
            .parse::<u32>()
            .map_err(|e| format!("invalid vout in seed '{trimmed}': {e}"))?;
        Ok(TraceSeed::OutPoint {
            outpoint: OutPoint { txid, vout },
        })
    } else {
        let txid = Txid::from_str(trimmed).map_err(|e| format!("invalid txid '{trimmed}': {e}"))?;
        Ok(TraceSeed::Tx { txid })
    }
}
