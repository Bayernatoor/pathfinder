//! CLI/environment configuration and server safety limits for `pathfinder-server`.

use std::fmt;
use std::fs::File;
use std::io::Read;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};

use bitcoin::Network;
use clap::{Args, Parser, ValueEnum};
use pathfinder_net::redact_url;

/// Default maximum HTTP request body size (16 MiB, matching `pathfinder-core`'s PSBT/tx cap).
pub const DEFAULT_MAX_BODY_BYTES: usize = 16 * 1024 * 1024;

/// Absolute upper ceiling for `--max-body-bytes` (32 MiB).
pub const MAX_ALLOWED_BODY_BYTES: usize = 32 * 1024 * 1024;

/// Maximum size for local credential or PEM CA files read at startup (1 MiB).
pub const MAX_CONFIG_FILE_BYTES: u64 = 1024 * 1024;

/// Default maximum concurrent multi-hop UTXO trace jobs.
pub const DEFAULT_MAX_CONCURRENT_TRACES: usize = 4;

/// Default maximum concurrent CPU-bound audit / PSBT / consolidation jobs.
pub const DEFAULT_MAX_CONCURRENT_AUDITS: usize = 8;

/// Hard upper bound on `TraceConfig::max_depth` accepted by the HTTP API.
pub const SERVER_MAX_TRACE_DEPTH: usize = 12;

/// Hard upper bound on `TraceConfig::max_nodes` accepted by the HTTP API.
pub const SERVER_MAX_TRACE_NODES: usize = 1_000;

/// Hard upper bound on `TraceConfig::max_edges` accepted by the HTTP API.
pub const SERVER_MAX_TRACE_EDGES: usize = 5_000;

/// Hard upper bound on `TraceConfig::max_hub_fanout` accepted by the HTTP API.
pub const SERVER_MAX_HUB_FANOUT: usize = 500;

/// Hard upper bound on transactions accepted in an offline JSON trace bundle.
pub const SERVER_MAX_BUNDLE_TXS: usize = 2_000;

/// Hard upper bound on consensus weight (WU) for a single offline transaction.
pub const SERVER_MAX_TX_WEIGHT_WU: u64 = 4_000_000;

/// Hard upper bound on combined inputs + outputs for a single offline transaction.
pub const SERVER_MAX_TX_IO_TOTAL: usize = 10_000;

/// Hard upper bound on `WalletUtxo` inventory items accepted by `POST /api/v1/plan`.
pub const SERVER_MAX_PLAN_UTXOS: usize = 10_000;

/// Hard upper bound on selected UTXOs in a simulated consolidation transaction.
pub const SERVER_MAX_CONSOLIDATION_INPUTS: usize = 2_000;

/// Hard upper bound on non-empty BIP-329 JSONL lines accepted by `/api/v1/plan` or `/api/v1/trace`.
pub const SERVER_MAX_BIP329_RECORDS: usize = 20_000;

/// Supported Bitcoin networks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ServerNetwork {
    /// Bitcoin mainnet (`bc1...`).
    Mainnet,
    /// Signet (`tb1...`).
    Signet,
    /// Testnet3 (`tb1...`).
    Testnet,
    /// Testnet4 (`tb1...`, BIP-94).
    Testnet4,
    /// Local regtest (`bcrt1...`).
    Regtest,
}

impl From<ServerNetwork> for Network {
    fn from(val: ServerNetwork) -> Self {
        match val {
            ServerNetwork::Mainnet => Self::Bitcoin,
            ServerNetwork::Signet => Self::Signet,
            ServerNetwork::Testnet => Self::Testnet,
            ServerNetwork::Testnet4 => Self::Testnet4,
            ServerNetwork::Regtest => Self::Regtest,
        }
    }
}

/// Sovereign-first blockchain data-source connection arguments (flags or `PATHFINDER_*` env vars).
///
/// Omit all backend flags to run `pathfinder-server` in pure offline mode (PSBT audits, raw-tx
/// hex audits, BIP-329 consolidation planning, and offline bundle tracing work with zero network).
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

    /// File containing Bitcoin Core `rpcpassword` (single line, trimmed; or set `PATHFINDER_RPC_PASS`).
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

    /// Pin exact leaf certificate SHA-256 digest (64 hex chars) for self-signed TLS servers.
    #[arg(long, env = "PATHFINDER_TLS_PIN_SHA256")]
    pub tls_pin_sha256: Option<String>,

    /// Esplora / mempool.space REST base URL.
    #[arg(long, env = "PATHFINDER_ESPLORA", hide_env_values = true)]
    pub esplora: Option<String>,

    /// Mark an `.onion` or SOCKS5-tunneled Esplora endpoint as `SelfHostedTor`.
    #[arg(long, env = "PATHFINDER_ESPLORA_SELF_HOSTED")]
    pub esplora_self_hosted: bool,

    /// Optional SOCKS5 proxy `host:port` (e.g., `127.0.0.1:9050`; required for `.onion`).
    #[arg(long, env = "PATHFINDER_SOCKS5", hide_env_values = true)]
    pub socks5: Option<String>,

    /// Also route local/LAN (`SovereignLocal`) endpoints through `--socks5` (for SSH `-D` tunnels).
    #[arg(long, env = "PATHFINDER_SOCKS5_LOCAL")]
    pub socks5_local: bool,

    /// Bitcoin network.
    #[arg(long, value_enum, default_value_t = ServerNetwork::Mainnet, env = "PATHFINDER_NETWORK")]
    pub network: ServerNetwork,

    /// Disable the in-memory `CachingDataSource` wrapper.
    #[arg(long)]
    pub no_cache: bool,

    /// Per-request backend network timeout in seconds.
    #[arg(long, default_value_t = 30)]
    pub timeout_secs: u64,
}

impl BackendArgs {
    /// Return a normalized copy treating empty/whitespace-only optional string values (such as
    /// `PATHFINDER_SOCKS5=""` from `.env` templates) as `None`.
    #[must_use]
    pub fn normalized(&self) -> Self {
        let mut copy = self.clone();
        copy.rpc_url = non_empty_trimmed(copy.rpc_url);
        copy.rpc_user = non_empty_trimmed(copy.rpc_user);
        copy.electrum = non_empty_trimmed(copy.electrum);
        copy.tls_pin_sha256 = non_empty_trimmed(copy.tls_pin_sha256);
        copy.esplora = non_empty_trimmed(copy.esplora);
        copy.socks5 = non_empty_trimmed(copy.socks5);
        copy
    }

    /// Returns `true` when at least one non-empty online backend endpoint was configured.
    #[must_use]
    pub fn has_any_backend(&self) -> bool {
        self.rpc_url
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty())
            || self
                .electrum
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty())
            || self
                .esplora
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty())
    }
}

fn non_empty_trimmed(val: Option<String>) -> Option<String> {
    val.and_then(|s| {
        let trimmed = s.trim();
        if trimmed.is_empty() {
            None
        } else {
            Some(trimmed.to_string())
        }
    })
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

/// Command-line and environment configuration for the `pathfinder-server` HTTP/SSE daemon.
#[derive(Clone, Parser)]
#[command(name = "pathfinder-server", version, about)]
pub struct ServerArgs {
    /// Socket address to bind (`127.0.0.1:3030` by default).
    #[arg(
        long,
        default_value_t = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 3030),
        env = "PATHFINDER_SERVER_BIND"
    )]
    pub bind: SocketAddr,

    /// Explicitly acknowledge binding to a non-loopback interface (e.g. Start9/LAN reverse proxy).
    #[arg(long, env = "PATHFINDER_SERVER_ALLOW_NON_LOOPBACK")]
    pub allow_non_loopback: bool,

    /// Additional allowed HTTP `Host` header hostnames (comma-separated, e.g. `pathfinder.local,xyz.onion`).
    #[arg(long, value_delimiter = ',', env = "PATHFINDER_SERVER_ALLOWED_HOSTS")]
    pub allowed_host: Vec<String>,

    /// Additional allowed browser `Origin` headers for CORS (comma-separated exact `scheme://host[:port]`).
    #[arg(long, value_delimiter = ',', env = "PATHFINDER_SERVER_ALLOWED_ORIGINS")]
    pub allowed_origin: Vec<String>,

    /// Path to a single-line Bearer API token file (alternatively set `PATHFINDER_SERVER_API_TOKEN` env var).
    #[arg(long, env = "PATHFINDER_SERVER_API_TOKEN_FILE")]
    pub api_token_file: Option<PathBuf>,

    /// Maximum HTTP request body size in bytes (1 KiB to 32 MiB; default 16 MiB).
    #[arg(
        long,
        default_value_t = DEFAULT_MAX_BODY_BYTES,
        env = "PATHFINDER_SERVER_MAX_BODY_BYTES"
    )]
    pub max_body_bytes: usize,

    /// Maximum concurrent multi-hop UTXO trace requests.
    #[arg(
        long,
        default_value_t = DEFAULT_MAX_CONCURRENT_TRACES,
        env = "PATHFINDER_SERVER_MAX_TRACES"
    )]
    pub max_concurrent_traces: usize,

    /// Maximum concurrent CPU-bound audit, PSBT, and consolidation requests.
    #[arg(
        long,
        default_value_t = DEFAULT_MAX_CONCURRENT_AUDITS,
        env = "PATHFINDER_SERVER_MAX_AUDITS"
    )]
    pub max_concurrent_audits: usize,

    /// Allow trace requests against `PublicThirdParty` backends to exceed `public_safe()` budgets.
    #[arg(long, env = "PATHFINDER_SERVER_ALLOW_UNBOUNDED_PUBLIC")]
    pub allow_unbounded_public: bool,

    /// Public observatory mode (for shared hosts like `pathfinder.wehodlbtc.com`): enforces
    /// `public_safe()` trace caps, disables server-side PSBT/BIP-329 uploads so personal wallet
    /// files stay strictly client-side, and disables live Watch polling in the UI.
    #[arg(long, env = "PATHFINDER_SERVER_PUBLIC_MODE")]
    pub public_mode: bool,

    /// Sovereign blockchain backend connection configuration (omit all flags for pure offline mode).
    #[command(flatten)]
    pub backend: BackendArgs,
}

impl fmt::Debug for ServerArgs {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServerArgs")
            .field("bind", &self.bind)
            .field("allow_non_loopback", &self.allow_non_loopback)
            .field("allowed_host", &self.allowed_host)
            .field("allowed_origin", &self.allowed_origin)
            .field("api_token_file", &self.api_token_file)
            .field("max_body_bytes", &self.max_body_bytes)
            .field("max_concurrent_traces", &self.max_concurrent_traces)
            .field("max_concurrent_audits", &self.max_concurrent_audits)
            .field("allow_unbounded_public", &self.allow_unbounded_public)
            .field("public_mode", &self.public_mode)
            .field("backend", &self.backend)
            .finish()
    }
}

/// Runtime resource ceilings enforced across HTTP handlers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ServerLimits {
    /// Maximum HTTP request body size in bytes.
    pub max_body_bytes: usize,
    /// Maximum concurrent multi-hop UTXO trace jobs.
    pub max_concurrent_traces: usize,
    /// Maximum concurrent CPU-bound audit / PSBT / planner jobs.
    pub max_concurrent_audits: usize,
    /// Whether `PublicThirdParty` backends may exceed `TraceConfig::public_safe()` budgets.
    pub allow_unbounded_public: bool,
    /// Public observatory posture: enforces `public_safe()` caps and disables server-side PSBT/plan uploads.
    pub public_mode: bool,
}

impl Default for ServerLimits {
    fn default() -> Self {
        Self {
            max_body_bytes: DEFAULT_MAX_BODY_BYTES,
            max_concurrent_traces: DEFAULT_MAX_CONCURRENT_TRACES,
            max_concurrent_audits: DEFAULT_MAX_CONCURRENT_AUDITS,
            allow_unbounded_public: false,
            public_mode: false,
        }
    }
}

impl ServerArgs {
    /// Validate bind safety, origin allowlists, and resource limit invariants before listening.
    pub fn validate(&self) -> Result<ServerLimits, String> {
        if !self.bind.ip().is_loopback() && !self.allow_non_loopback {
            return Err(format!(
                "refusing to bind non-loopback address {} without --allow-non-loopback (prevents accidental LAN/public exposure of your Bitcoin node)",
                self.bind
            ));
        }
        for raw_origin in &self.allowed_origin {
            let trimmed = raw_origin.trim();
            if trimmed.is_empty() {
                continue;
            }
            if trimmed == "*" {
                return Err(
                    "wildcard '*' is not permitted in --allowed-origin (specify exact http:// or https:// origins)"
                        .to_string(),
                );
            }
            if !(trimmed.starts_with("http://") || trimmed.starts_with("https://")) {
                return Err(format!(
                    "invalid --allowed-origin '{trimmed}': expected exact 'http://host[:port]' or 'https://host[:port]'"
                ));
            }
        }
        if self.max_body_bytes < 1024 || self.max_body_bytes > MAX_ALLOWED_BODY_BYTES {
            return Err(format!(
                "--max-body-bytes must be between 1024 and {MAX_ALLOWED_BODY_BYTES}"
            ));
        }
        if self.max_concurrent_traces == 0 {
            return Err("--max-concurrent-traces must be at least 1".to_string());
        }
        if self.max_concurrent_audits == 0 {
            return Err("--max-concurrent-audits must be at least 1".to_string());
        }
        Ok(ServerLimits {
            max_body_bytes: self.max_body_bytes,
            max_concurrent_traces: self.max_concurrent_traces,
            max_concurrent_audits: self.max_concurrent_audits,
            allow_unbounded_public: !self.public_mode && self.allow_unbounded_public,
            public_mode: self.public_mode,
        })
    }

    /// Resolve and strictly validate an optional Bearer API token from `--api-token-file` or
    /// `PATHFINDER_SERVER_API_TOKEN`.
    pub fn resolve_api_token(&self) -> Result<Option<String>, String> {
        let env_token = std::env::var("PATHFINDER_SERVER_API_TOKEN")
            .ok()
            .filter(|s| !s.is_empty());

        let raw_token = match (&self.api_token_file, env_token) {
            (Some(_), Some(_)) => {
                return Err(
                    "specify either --api-token-file or PATHFINDER_SERVER_API_TOKEN, not both"
                        .to_string(),
                );
            }
            (Some(path), None) => {
                let bytes = read_bounded_file(path, MAX_CONFIG_FILE_BYTES)?;
                let text = String::from_utf8(bytes).map_err(|_| {
                    format!("API token file '{}' is not valid UTF-8", path.display())
                })?;
                Some(text.trim_end_matches(['\r', '\n']).to_string())
            }
            (None, Some(tok)) => Some(tok.trim_end_matches(['\r', '\n']).to_string()),
            (None, None) => None,
        };

        match raw_token {
            Some(tok) => {
                validate_api_token(&tok)?;
                Ok(Some(tok))
            }
            None => Ok(None),
        }
    }
}

/// Validate that a configured Bearer API token is non-empty and contains only printable non-whitespace ASCII.
pub(crate) fn validate_api_token(token: &str) -> Result<(), String> {
    if token.is_empty() {
        return Err("API token cannot be empty".to_string());
    }
    if token.bytes().any(|b| b <= 0x20 || b >= 0x7f) {
        return Err(
            "API token must contain only visible ASCII characters without whitespace or control bytes"
                .to_string(),
        );
    }
    Ok(())
}

/// Read a local configuration or secret file with a strict byte cap.
pub(crate) fn read_bounded_file(path: &Path, max_bytes: u64) -> Result<Vec<u8>, String> {
    let file = File::open(path).map_err(|e| format!("failed to open '{}': {e}", path.display()))?;
    let mut limited = file.take(max_bytes.saturating_add(1));
    let mut buf = Vec::new();
    limited
        .read_to_end(&mut buf)
        .map_err(|e| format!("failed to read '{}': {e}", path.display()))?;
    if u64::try_from(buf.len()).unwrap_or(u64::MAX) > max_bytes {
        return Err(format!(
            "file '{}' exceeds maximum allowed size ({max_bytes} bytes)",
            path.display()
        ));
    }
    Ok(buf)
}
