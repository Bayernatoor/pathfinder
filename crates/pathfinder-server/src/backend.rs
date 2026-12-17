//! Sovereign-first blockchain backend factory and coalesced health probe for `pathfinder-server`.
//!
//! Uses a thin `SharedDataSource<T>(Arc<T>)` adapter so the active cached/composite
//! data source and the `/api/v1/health` probe share the exact same underlying client
//! connection pools and `.cookie` reload caches.

use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use bitcoin::{Network, OutPoint, Script, ScriptBuf, Txid};
use pathfinder_core::{
    BlockchainDataSource, BlockchainError, DataSourceCapabilities, OutspendStatus, PrivacyTier,
    ResolvedTransaction, ScriptHistoryPage,
};
use pathfinder_net::{
    BitcoinRpcClient, BitcoinRpcConfig, CachingDataSource, CompositeDataSource, ElectrumClient,
    ElectrumConfig, ElectrumTransport, EsploraClient, EsploraConfig, RpcAuth, Socks5Config,
    TlsVerify, classify_host_privacy_tier, is_onion_host, merge_capabilities, parse_url_host,
    worst_privacy_tier,
};
use serde::Serialize;
use tokio::sync::Mutex;

use crate::config::{BackendArgs, MAX_CONFIG_FILE_BYTES, read_bounded_file};
use crate::error::sanitize_error_text;

/// Short coalescing TTL for `/api/v1/health` probes so concurrent health checks cannot flood
/// `bitcoind`'s RPC queue or drain third-party indexer rate limits.
const HEALTH_CACHE_TTL: Duration = Duration::from_secs(2);

/// Thin `Arc<T>` adapter forwarding every [`BlockchainDataSource`] method (including batch
/// outspends) so `CompositeDataSource` and [`HealthProbe`] share one connection pool.
#[derive(Debug)]
struct SharedDataSource<T>(Arc<T>);

impl<T> Clone for SharedDataSource<T> {
    fn clone(&self) -> Self {
        Self(Arc::clone(&self.0))
    }
}

#[async_trait]
impl<T: BlockchainDataSource + Send + Sync + 'static> BlockchainDataSource for SharedDataSource<T> {
    fn backend_name(&self) -> &'static str {
        self.0.backend_name()
    }

    fn privacy_tier(&self) -> PrivacyTier {
        self.0.privacy_tier()
    }

    fn network(&self) -> Network {
        self.0.network()
    }

    fn capabilities(&self) -> DataSourceCapabilities {
        self.0.capabilities()
    }

    async fn get_tip_height(&self) -> Result<u32, BlockchainError> {
        self.0.get_tip_height().await
    }

    async fn get_resolved_transaction(
        &self,
        txid: &Txid,
    ) -> Result<ResolvedTransaction, BlockchainError> {
        self.0.get_resolved_transaction(txid).await
    }

    async fn get_resolved_transactions_batch(
        &self,
        txids: &[Txid],
    ) -> Vec<(Txid, Result<ResolvedTransaction, BlockchainError>)> {
        self.0.get_resolved_transactions_batch(txids).await
    }

    async fn get_outspend(&self, outpoint: &OutPoint) -> Result<OutspendStatus, BlockchainError> {
        self.0.get_outspend(outpoint).await
    }

    async fn get_tx_outspends(
        &self,
        txid: &Txid,
        output_scripts: Option<&[ScriptBuf]>,
    ) -> Result<Vec<OutspendStatus>, BlockchainError> {
        self.0.get_tx_outspends(txid, output_scripts).await
    }

    async fn get_outspends_batch(
        &self,
        outpoints: &[OutPoint],
    ) -> Vec<(OutPoint, Result<OutspendStatus, BlockchainError>)> {
        self.0.get_outspends_batch(outpoints).await
    }

    async fn get_script_history(
        &self,
        script_pubkey: &Script,
        limit: usize,
        cursor: Option<&str>,
    ) -> Result<ScriptHistoryPage, BlockchainError> {
        self.0
            .get_script_history(script_pubkey, limit, cursor)
            .await
    }
}

/// Snapshot returned by [`ServerBackend::probe_health`].
#[derive(Debug, Clone, Serialize)]
pub struct BackendHealthSnapshot {
    /// Operational mode (`"online"` or `"offline"`).
    pub mode: &'static str,
    /// Active backend name.
    pub backend: String,
    /// Configured Bitcoin network.
    pub network: String,
    /// Conservative [`PrivacyTier`] of the active backend.
    pub privacy_tier: PrivacyTier,
    /// Whether all configured backends passed health and network checks.
    pub reachable: bool,
    /// Reachable primary chain tip height (when online).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tip_height: Option<u32>,
    /// Sanitized primary probe error, if any.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// Reachable secondary indexer tip height on composite stacks.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub secondary_tip_height: Option<u32>,
    /// Sanitized secondary probe error, if any.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub secondary_error: Option<String>,
    /// Advertised backend capabilities.
    pub capabilities: DataSourceCapabilities,
    /// Plain-English stack status guidance.
    pub guidance: String,
}

enum HealthProbe {
    Rpc(Arc<BitcoinRpcClient>),
    Generic(Arc<dyn BlockchainDataSource>),
    RpcElectrum(Arc<BitcoinRpcClient>, Arc<ElectrumClient>),
    RpcEsplora(Arc<BitcoinRpcClient>, Arc<EsploraClient>),
}

enum BackendKind {
    Offline {
        network: Network,
    },
    Online {
        source: Arc<dyn BlockchainDataSource>,
        probe: HealthProbe,
        network: Network,
        health_cache: Box<Mutex<Option<(Instant, BackendHealthSnapshot)>>>,
    },
}

/// Configured blockchain backend for `pathfinder-server` (pure offline or online node/indexer).
pub struct ServerBackend {
    inner: BackendKind,
}

impl ServerBackend {
    /// Construct an offline-only backend.
    #[must_use]
    pub const fn offline(network: Network) -> Self {
        Self {
            inner: BackendKind::Offline { network },
        }
    }

    /// Construct an online backend backed by a [`BitcoinRpcClient`] with full `verify_network()`
    /// health verification.
    #[must_use]
    pub fn from_rpc(rpc: Arc<BitcoinRpcClient>, no_cache: bool) -> Self {
        let network = rpc.network();
        let source = wrap_optional_cache(SharedDataSource(Arc::clone(&rpc)), no_cache);
        Self {
            inner: BackendKind::Online {
                source,
                probe: HealthProbe::Rpc(rpc),
                network,
                health_cache: Box::new(Mutex::new(None)),
            },
        }
    }

    /// Construct an online backend from any shared [`BlockchainDataSource`] (useful for
    /// custom embedding and deterministic in-process tests).
    #[must_use]
    pub fn from_data_source(source: Arc<dyn BlockchainDataSource>) -> Self {
        let network = source.network();
        Self {
            inner: BackendKind::Online {
                probe: HealthProbe::Generic(Arc::clone(&source)),
                source,
                network,
                health_cache: Box::new(Mutex::new(None)),
            },
        }
    }

    /// Build a [`ServerBackend`] from CLI/env [`BackendArgs`].
    pub fn from_args(raw_args: &BackendArgs) -> Result<Self, String> {
        let args = raw_args.normalized();
        let network: Network = args.network.into();
        if !args.has_any_backend() {
            return Ok(Self::offline(network));
        }

        if args.electrum.is_some() && args.esplora.is_some() {
            return Err(
                "specify either --electrum or --esplora as the spend-index backend, not both"
                    .to_string(),
            );
        }
        if args.timeout_secs == 0 {
            return Err("--timeout-secs must be at least 1".to_string());
        }

        let timeout = Duration::from_secs(args.timeout_secs);
        let tls_verify = resolve_tls_verify(&args)?;
        let socks5 = args
            .socks5
            .as_deref()
            .map(|s| Socks5Config::new(s.to_string()));

        let rpc_client = match args.rpc_url.as_deref() {
            Some(url) => {
                let auth = resolve_rpc_auth(&args)?;
                let mut cfg = BitcoinRpcConfig::new(url, auth, network);
                cfg.request_timeout = timeout;
                let host =
                    parse_url_host(url).map_err(|e| format!("failed to parse --rpc-url: {e}"))?;
                cfg.socks5_proxy = socks5_for_host(socks5.as_ref(), &host, args.socks5_local);
                cfg.tls_verify = tls_verify.clone();
                Some(Arc::new(BitcoinRpcClient::new(cfg).map_err(|e| {
                    format!("failed to initialize Bitcoin Core RPC client: {e}")
                })?))
            }
            None => None,
        };

        let electrum_client = match args.electrum.as_deref() {
            Some(endpoint) => {
                let (host, port) = parse_host_port(endpoint)?;
                let transport = if args.electrum_tls {
                    ElectrumTransport::Tls(tls_verify.clone())
                } else {
                    ElectrumTransport::Tcp
                };
                let electrum_socks = socks5_for_host(socks5.as_ref(), &host, args.socks5_local);
                let mut cfg = ElectrumConfig::new(host, port, transport, network);
                cfg.request_timeout = timeout;
                cfg.socks5_proxy = electrum_socks;
                Some(Arc::new(ElectrumClient::new(cfg).map_err(|e| {
                    format!("failed to initialize Electrum client: {e}")
                })?))
            }
            None => None,
        };

        let esplora_client = match args.esplora.as_deref() {
            Some(base_url) => {
                let mut cfg = EsploraConfig::new(base_url, network);
                cfg.request_timeout = timeout;
                let host = parse_url_host(base_url)
                    .map_err(|e| format!("failed to parse --esplora URL: {e}"))?;
                cfg.socks5_proxy = socks5_for_host(socks5.as_ref(), &host, args.socks5_local);
                cfg.tls_verify = tls_verify;
                let has_socks5 = cfg.socks5_proxy.is_some();
                if args.esplora_self_hosted {
                    apply_esplora_self_hosted(&mut cfg, base_url, has_socks5)?;
                }
                Some(Arc::new(EsploraClient::new(cfg).map_err(|e| {
                    format!("failed to initialize Esplora client: {e}")
                })?))
            }
            None => None,
        };

        let (source, probe): (Arc<dyn BlockchainDataSource>, HealthProbe) =
            match (rpc_client, electrum_client, esplora_client) {
                (Some(rpc), Some(elec), None) => {
                    let comp = CompositeDataSource::new(
                        SharedDataSource(Arc::clone(&rpc)),
                        SharedDataSource(Arc::clone(&elec)),
                    )
                    .map_err(|e| format!("failed to compose Core + Electrum: {e}"))?;
                    (
                        wrap_optional_cache(comp, args.no_cache),
                        HealthProbe::RpcElectrum(rpc, elec),
                    )
                }
                (Some(rpc), None, Some(esp)) => {
                    let comp = CompositeDataSource::new(
                        SharedDataSource(Arc::clone(&rpc)),
                        SharedDataSource(Arc::clone(&esp)),
                    )
                    .map_err(|e| format!("failed to compose Core + Esplora: {e}"))?;
                    (
                        wrap_optional_cache(comp, args.no_cache),
                        HealthProbe::RpcEsplora(rpc, esp),
                    )
                }
                (Some(rpc), None, None) => (
                    wrap_optional_cache(SharedDataSource(Arc::clone(&rpc)), args.no_cache),
                    HealthProbe::Rpc(rpc),
                ),
                (None, Some(elec), None) => {
                    let dyn_elec: Arc<dyn BlockchainDataSource> = elec.clone();
                    (
                        wrap_optional_cache(SharedDataSource(elec), args.no_cache),
                        HealthProbe::Generic(dyn_elec),
                    )
                }
                (None, None, Some(esp)) => {
                    let dyn_esp: Arc<dyn BlockchainDataSource> = esp.clone();
                    (
                        wrap_optional_cache(SharedDataSource(esp), args.no_cache),
                        HealthProbe::Generic(dyn_esp),
                    )
                }
                _ => return Err("invalid backend combination".to_string()),
            };

        Ok(Self {
            inner: BackendKind::Online {
                source,
                probe,
                network,
                health_cache: Box::new(Mutex::new(None)),
            },
        })
    }

    /// Configured Bitcoin network.
    #[must_use]
    pub const fn network(&self) -> Network {
        match self.inner {
            BackendKind::Offline { network } | BackendKind::Online { network, .. } => network,
        }
    }

    /// Active [`PrivacyTier`].
    #[must_use]
    pub fn privacy_tier(&self) -> PrivacyTier {
        match &self.inner {
            BackendKind::Offline { .. } => PrivacyTier::Offline,
            BackendKind::Online { source, .. } => source.privacy_tier(),
        }
    }

    /// Active backend name for startup logs and health snapshots.
    #[must_use]
    pub fn backend_label(&self) -> String {
        match &self.inner {
            BackendKind::Offline { .. } => "offline".to_string(),
            BackendKind::Online { probe, .. } => match probe {
                HealthProbe::Rpc(rpc) => rpc.backend_name().to_string(),
                HealthProbe::Generic(src) => src.backend_name().to_string(),
                HealthProbe::RpcElectrum(rpc, elec) => {
                    format!("composite({}+{})", rpc.backend_name(), elec.backend_name())
                }
                HealthProbe::RpcEsplora(rpc, esp) => {
                    format!("composite({}+{})", rpc.backend_name(), esp.backend_name())
                }
            },
        }
    }

    /// Return the active online [`BlockchainDataSource`], if configured.
    #[must_use]
    pub fn online_source(&self) -> Option<Arc<dyn BlockchainDataSource>> {
        match &self.inner {
            BackendKind::Offline { .. } => None,
            BackendKind::Online { source, .. } => Some(Arc::clone(source)),
        }
    }

    /// Probe live backend health with short-lived singleflight/TTL coalescing and concurrent
    /// primary+secondary probing on composite stacks.
    pub async fn probe_health(&self) -> BackendHealthSnapshot {
        match &self.inner {
            BackendKind::Offline { network } => BackendHealthSnapshot {
                mode: "offline",
                backend: "offline".to_string(),
                network: format!("{network:?}"),
                privacy_tier: PrivacyTier::Offline,
                reachable: true,
                tip_height: None,
                error: None,
                secondary_tip_height: None,
                secondary_error: None,
                capabilities: DataSourceCapabilities::default(),
                guidance: "Offline mode active: raw-tx audit, PSBT pre-flight, BIP-329 planner, and offline trace bundles are enabled.".to_string(),
            },
            BackendKind::Online {
                probe,
                network,
                health_cache,
                ..
            } => {
                // Coalesce concurrent `/api/v1/health` bursts under the cache mutex so rapid
                // probes share one live backend round-trip within `HEALTH_CACHE_TTL`.
                let mut guard = health_cache.lock().await;
                if let Some((captured_at, ref cached)) = *guard
                    && captured_at.elapsed() < HEALTH_CACHE_TTL
                {
                    return cached.clone();
                }

                let (
                    backend,
                    privacy_tier,
                    capabilities,
                    tip_height,
                    error,
                    secondary_tip_height,
                    secondary_error,
                ) = match probe {
                    HealthProbe::Rpc(rpc) => {
                        let (tip, err) = probe_rpc(rpc).await;
                        (
                            rpc.backend_name().to_string(),
                            rpc.privacy_tier(),
                            rpc.capabilities(),
                            tip,
                            err,
                            None,
                            None,
                        )
                    }
                    HealthProbe::Generic(src) => {
                        let (tip, err) = probe_generic(src.as_ref()).await;
                        (
                            src.backend_name().to_string(),
                            src.privacy_tier(),
                            src.capabilities(),
                            tip,
                            err,
                            None,
                            None,
                        )
                    }
                    HealthProbe::RpcElectrum(rpc, elec) => {
                        let ((p_tip, p_err), (s_tip, s_err)) =
                            tokio::join!(probe_rpc(rpc), probe_generic(elec.as_ref()));
                        (
                            format!("composite({}+{})", rpc.backend_name(), elec.backend_name()),
                            worst_privacy_tier(rpc.privacy_tier(), elec.privacy_tier()),
                            merge_capabilities(rpc.capabilities(), elec.capabilities()),
                            p_tip,
                            p_err,
                            s_tip,
                            s_err,
                        )
                    }
                    HealthProbe::RpcEsplora(rpc, esp) => {
                        let ((p_tip, p_err), (s_tip, s_err)) =
                            tokio::join!(probe_rpc(rpc), probe_generic(esp.as_ref()));
                        (
                            format!("composite({}+{})", rpc.backend_name(), esp.backend_name()),
                            worst_privacy_tier(rpc.privacy_tier(), esp.privacy_tier()),
                            merge_capabilities(rpc.capabilities(), esp.capabilities()),
                            p_tip,
                            p_err,
                            s_tip,
                            s_err,
                        )
                    }
                };

                let primary_failed = error.is_some();
                let secondary_failed = secondary_error.is_some();
                let reachable = !primary_failed && !secondary_failed;
                let guidance = health_guidance(capabilities, primary_failed, secondary_failed);

                let snapshot = BackendHealthSnapshot {
                    mode: "online",
                    backend,
                    network: format!("{network:?}"),
                    privacy_tier,
                    reachable,
                    tip_height,
                    error,
                    secondary_tip_height,
                    secondary_error,
                    capabilities,
                    guidance: guidance.to_string(),
                };
                *guard = Some((Instant::now(), snapshot.clone()));
                snapshot
            }
        }
    }
}

async fn probe_rpc(rpc: &BitcoinRpcClient) -> (Option<u32>, Option<String>) {
    match rpc.get_tip_height().await {
        Ok(tip) => match rpc.verify_network().await {
            Ok(()) => (Some(tip), None),
            Err(e) => (Some(tip), Some(sanitize_error_text(&e.to_string()))),
        },
        Err(e) => (None, Some(sanitize_error_text(&e.to_string()))),
    }
}

async fn probe_generic(source: &dyn BlockchainDataSource) -> (Option<u32>, Option<String>) {
    match source.get_tip_height().await {
        Ok(tip) => (Some(tip), None),
        Err(e) => (None, Some(sanitize_error_text(&e.to_string()))),
    }
}

fn health_guidance(
    caps: DataSourceCapabilities,
    primary_failed: bool,
    secondary_failed: bool,
) -> &'static str {
    if primary_failed && secondary_failed {
        "Unreachable: both primary backend and secondary indexer failed health checks."
    } else if primary_failed {
        "Unreachable: primary backend health check failed."
    } else if secondary_failed {
        "Degraded: primary backend is reachable, but secondary indexer failed health check."
    } else if caps.tx_lookup && caps.outspend_lookup {
        "Full stack active: single-tx audit, backward tracing, and forward outspend tracing enabled."
    } else if caps.tx_lookup {
        "Core-only mode: single-tx audit and backward tracing active. Add --electrum (Electrs/Fulcrum) or --esplora to unlock forward tracing."
    } else {
        "Limited backend: transaction lookups are disabled."
    }
}

fn wrap_optional_cache<C: BlockchainDataSource + 'static>(
    inner: C,
    no_cache: bool,
) -> Arc<dyn BlockchainDataSource> {
    if no_cache {
        Arc::new(inner)
    } else {
        Arc::new(CachingDataSource::new(inner))
    }
}

fn socks5_for_host(
    socks5: Option<&Socks5Config>,
    host: &str,
    proxy_local: bool,
) -> Option<Socks5Config> {
    let proxy = socks5?;
    if !proxy_local
        && classify_host_privacy_tier(host, PrivacyTier::SelfHostedTor)
            == PrivacyTier::SovereignLocal
    {
        return None;
    }
    Some(proxy.clone())
}

fn apply_esplora_self_hosted(
    cfg: &mut EsploraConfig,
    base_url: &str,
    has_socks5: bool,
) -> Result<(), String> {
    let host = parse_url_host(base_url).map_err(|e| format!("invalid --esplora URL: {e}"))?;
    if classify_host_privacy_tier(&host, PrivacyTier::PublicThirdParty)
        == PrivacyTier::SovereignLocal
    {
        return Ok(());
    }
    if is_onion_host(&host) || has_socks5 {
        cfg.privacy_tier = Some(PrivacyTier::SelfHostedTor);
        Ok(())
    } else {
        Err(
            "--esplora-self-hosted on a non-local clearnet URL requires --socks5 (or use a .onion / local LAN endpoint)"
                .to_string(),
        )
    }
}

fn resolve_rpc_auth(args: &BackendArgs) -> Result<RpcAuth, String> {
    let env_pass = std::env::var("PATHFINDER_RPC_PASS")
        .ok()
        .filter(|s| !s.is_empty());

    if let Some(ref cookie) = args.rpc_cookie {
        if args.rpc_user.is_some() || env_pass.is_some() || args.rpc_pass_file.is_some() {
            return Err(
                "specify either --rpc-cookie or --rpc-user with --rpc-pass-file / PATHFINDER_RPC_PASS, not both"
                    .to_string(),
            );
        }
        return Ok(RpcAuth::CookieFile(cookie.clone()));
    }

    match (&args.rpc_user, env_pass, &args.rpc_pass_file) {
        (Some(_), Some(_), Some(_)) => {
            Err("specify either PATHFINDER_RPC_PASS or --rpc-pass-file, not both".to_string())
        }
        (Some(user), Some(pass), None) => Ok(RpcAuth::UserPass {
            username: user.clone(),
            password: pass,
        }),
        (Some(user), None, Some(pass_file)) => {
            let bytes = read_bounded_file(pass_file, MAX_CONFIG_FILE_BYTES)?;
            let text = String::from_utf8(bytes).map_err(|_| {
                format!(
                    "RPC password file '{}' is not valid UTF-8",
                    pass_file.display()
                )
            })?;
            let password = text.trim_end_matches(['\r', '\n']).to_string();
            Ok(RpcAuth::UserPass {
                username: user.clone(),
                password,
            })
        }
        (Some(_), None, None) => Err(
            "--rpc-user requires --rpc-pass-file or PATHFINDER_RPC_PASS environment variable"
                .to_string(),
        ),
        (None, Some(_), _) | (None, _, Some(_)) => {
            Err("RPC password provided without --rpc-user / PATHFINDER_RPC_USER".to_string())
        }
        (None, None, None) => Ok(RpcAuth::None),
    }
}

fn resolve_tls_verify(args: &BackendArgs) -> Result<TlsVerify, String> {
    match (&args.tls_ca, &args.tls_pin_sha256) {
        (Some(_), Some(_)) => {
            Err("specify either --tls-ca or --tls-pin-sha256, not both".to_string())
        }
        (Some(ca_path), None) => {
            let pem = read_bounded_file(ca_path, MAX_CONFIG_FILE_BYTES)?;
            Ok(TlsVerify::CustomCaPem(pem))
        }
        (None, Some(pin_hex)) => {
            let pin = parse_sha256_pin(pin_hex)?;
            Ok(TlsVerify::CertSha256Pin(pin))
        }
        (None, None) => Ok(TlsVerify::SystemWebPki),
    }
}

fn parse_host_port(raw: &str) -> Result<(String, u16), String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("empty Electrum endpoint; expected host:port".to_string());
    }
    if trimmed.contains("://") {
        return Err(format!(
            "invalid Electrum endpoint '{trimmed}': omit URI scheme and pass host:port"
        ));
    }
    let (host, port_str) = if let Some(rest) = trimmed.strip_prefix('[') {
        let Some((ipv6_host, after)) = rest.split_once(']') else {
            return Err(format!(
                "invalid IPv6 Electrum endpoint '{trimmed}': missing closing ']'"
            ));
        };
        let Some(p) = after.strip_prefix(':') else {
            return Err(format!(
                "invalid IPv6 Electrum endpoint '{trimmed}': expected [addr]:port"
            ));
        };
        (ipv6_host, p)
    } else {
        let Some((h, p)) = trimmed.rsplit_once(':') else {
            return Err(format!(
                "invalid Electrum endpoint '{trimmed}': missing ':port'"
            ));
        };
        if h.contains(':') {
            return Err(format!(
                "invalid IPv6 Electrum endpoint '{trimmed}': wrap IPv6 literals in brackets"
            ));
        }
        (h, p)
    };
    if host.trim().is_empty() {
        return Err(format!("invalid Electrum endpoint '{trimmed}': empty host"));
    }
    let port = port_str
        .parse::<u16>()
        .map_err(|_| format!("invalid port in Electrum endpoint '{trimmed}'"))?;
    if port == 0 {
        return Err(format!("invalid port 0 in Electrum endpoint '{trimmed}'"));
    }
    Ok((host.to_string(), port))
}

fn parse_sha256_pin(raw: &str) -> Result<[u8; 32], String> {
    let cleaned = raw
        .trim()
        .strip_prefix("sha256:")
        .or_else(|| raw.trim().strip_prefix("SHA256:"))
        .unwrap_or_else(|| raw.trim());
    let hex_only: String = cleaned.chars().filter(|&c| c != ':').collect();
    if hex_only.len() != 64 {
        return Err(format!(
            "invalid --tls-pin-sha256: expected 64 hex characters (32 bytes), got {}",
            hex_only.len()
        ));
    }
    let mut out = [0u8; 32];
    let bytes = hex_only.as_bytes();
    for (idx, slot) in out.iter_mut().enumerate() {
        let hi = decode_hex_nibble(bytes[idx * 2])
            .ok_or_else(|| "invalid hex character in --tls-pin-sha256".to_string())?;
        let lo = decode_hex_nibble(bytes[idx * 2 + 1])
            .ok_or_else(|| "invalid hex character in --tls-pin-sha256".to_string())?;
        *slot = (hi << 4) | lo;
    }
    Ok(out)
}

const fn decode_hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}
