//! Electrum Protocol 1.4 client (compatible with Electrs, Fulcrum, and ElectrumX)
//! implementing [`BlockchainDataSource`] over TCP, `rustls` TLS, and optional Tor SOCKS5.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt;
use std::str::FromStr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use bitcoin::block::Header as BlockHeader;
use bitcoin::consensus::encode::deserialize_hex;
use bitcoin::{Network, OutPoint, Script, ScriptBuf, Transaction, Txid};
use pathfinder_core::model::is_op_return_script;
use pathfinder_core::{
    BlockchainDataSource, BlockchainError, DataSourceCapabilities, OutspendStatus, PrivacyTier,
    ResolvedTransaction, ScriptHistoryPage, TxStatus,
};
use serde::Deserialize;
use serde_json::value::RawValue;
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::sync::{Mutex, Semaphore};

use crate::transport::{
    DEFAULT_CONNECT_TIMEOUT, DEFAULT_MAX_RESPONSE_BYTES, DEFAULT_REQUEST_TIMEOUT, Socks5Config,
    TlsVerify, classify_host_privacy_tier, electrum_scripthash, validate_onion_proxy_policy,
};

/// Default maximum pooled Electrum TCP/TLS connections.
pub const DEFAULT_ELECTRUM_MAX_CONNECTIONS: usize = 2;

/// Default maximum Electrum JSON-RPC calls packed into one newline-delimited batch.
pub const DEFAULT_ELECTRUM_MAX_BATCH_SIZE: usize = 32;

/// Default maximum unique parent transactions fetched to resolve prevouts on one batch.
pub const DEFAULT_ELECTRUM_MAX_PARENT_LOOKUPS: usize = 256;

/// Default maximum candidate transactions scanned when resolving a spent outpoint on a reused script.
pub const DEFAULT_ELECTRUM_MAX_HISTORY_SCAN: usize = 200;

/// Transport security mode for [`ElectrumClient`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ElectrumTransport {
    /// Plaintext TCP (typical for local Electrs on `127.0.0.1:50001` or StartOS LAN).
    Tcp,
    /// TLS encrypted TCP via `rustls` (typical for Fulcrum on port `50002`).
    Tls(TlsVerify),
}

/// Configuration for [`ElectrumClient`].
#[derive(Debug, Clone)]
pub struct ElectrumConfig {
    /// Server hostname or IP (for example, `"127.0.0.1"`, `"electrs.embassy"`, or `"xyz.onion"`).
    pub host: String,
    /// Server TCP port (typically `50001` for TCP or `50002` for TLS).
    pub port: u16,
    /// Plaintext TCP or TLS verification policy.
    pub transport: ElectrumTransport,
    /// Expected Bitcoin network.
    pub network: Network,
    /// Optional explicit [`PrivacyTier`] override; auto-classified from `host` when `None`.
    pub privacy_tier: Option<PrivacyTier>,
    /// Optional SOCKS5 proxy (required when connecting to a `.onion` host).
    pub socks5_proxy: Option<Socks5Config>,
    /// TCP/TLS/SOCKS5 connect timeout.
    pub connect_timeout: Duration,
    /// Per-request/batch read+write timeout.
    pub request_timeout: Duration,
    /// Hard cap on any single newline-delimited JSON-RPC response line (bytes).
    pub max_line_bytes: usize,
    /// Maximum persistent connections kept in the pool.
    pub max_connections: usize,
    /// Maximum JSON-RPC requests sent in one Electrum batch line.
    pub max_batch_size: usize,
    /// Maximum unique parent transactions fetched to resolve input prevouts.
    pub max_parent_tx_lookups: usize,
    /// Maximum candidate spending transactions scanned per outspend lookup on reused scripts.
    pub max_scripthash_history_scan: usize,
    /// Client identifier sent during the Electrum `server.version` handshake.
    pub client_name: String,
}

impl ElectrumConfig {
    /// Construct a plaintext TCP [`ElectrumConfig`] (for example, local Electrs on port `50001`).
    #[must_use]
    pub fn tcp(host: impl Into<String>, port: u16, network: Network) -> Self {
        Self::new(host, port, ElectrumTransport::Tcp, network)
    }

    /// Construct a TLS [`ElectrumConfig`] (for example, Fulcrum on port `50002`).
    #[must_use]
    pub fn tls(
        host: impl Into<String>,
        port: u16,
        network: Network,
        tls_verify: TlsVerify,
    ) -> Self {
        Self::new(host, port, ElectrumTransport::Tls(tls_verify), network)
    }

    /// Construct an [`ElectrumConfig`] with explicit [`ElectrumTransport`].
    #[must_use]
    pub fn new(
        host: impl Into<String>,
        port: u16,
        transport: ElectrumTransport,
        network: Network,
    ) -> Self {
        Self {
            host: host.into(),
            port,
            transport,
            network,
            privacy_tier: None,
            socks5_proxy: None,
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            request_timeout: DEFAULT_REQUEST_TIMEOUT,
            max_line_bytes: DEFAULT_MAX_RESPONSE_BYTES,
            max_connections: DEFAULT_ELECTRUM_MAX_CONNECTIONS,
            max_batch_size: DEFAULT_ELECTRUM_MAX_BATCH_SIZE,
            max_parent_tx_lookups: DEFAULT_ELECTRUM_MAX_PARENT_LOOKUPS,
            max_scripthash_history_scan: DEFAULT_ELECTRUM_MAX_HISTORY_SCAN,
            client_name: concat!("pathfinder-net/", env!("CARGO_PKG_VERSION")).to_string(),
        }
    }

    /// Override the auto-classified [`PrivacyTier`].
    #[must_use]
    pub const fn with_privacy_tier(mut self, tier: PrivacyTier) -> Self {
        self.privacy_tier = Some(tier);
        self
    }

    /// Configure a SOCKS5 proxy (for Tor `.onion` or private tunnels).
    #[must_use]
    pub fn with_socks5_proxy(mut self, proxy: Socks5Config) -> Self {
        self.socks5_proxy = Some(proxy);
        self
    }

    /// Override connection and request timeouts.
    #[must_use]
    pub const fn with_timeouts(mut self, connect: Duration, request: Duration) -> Self {
        self.connect_timeout = connect;
        self.request_timeout = request;
        self
    }

    /// Override the maximum candidate transactions scanned on heavily-reused scripts.
    #[must_use]
    pub const fn with_max_scripthash_history_scan(mut self, cap: usize) -> Self {
        self.max_scripthash_history_scan = cap;
        self
    }

    /// Override the maximum JSON-RPC batch size.
    #[must_use]
    pub const fn with_max_batch_size(mut self, max_batch_size: usize) -> Self {
        self.max_batch_size = max_batch_size;
        self
    }
}

enum ElectrumStream {
    Plain(BufReader<TcpStream>),
    #[cfg(feature = "tls")]
    Tls(Box<BufReader<tokio_rustls::client::TlsStream<TcpStream>>>),
}

impl ElectrumStream {
    async fn write_line(&mut self, bytes: &[u8]) -> Result<(), std::io::Error> {
        match self {
            Self::Plain(r) => {
                r.get_mut().write_all(bytes).await?;
                r.get_mut().write_all(b"\n").await?;
                r.get_mut().flush().await
            }
            #[cfg(feature = "tls")]
            Self::Tls(r) => {
                r.get_mut().write_all(bytes).await?;
                r.get_mut().write_all(b"\n").await?;
                r.get_mut().flush().await
            }
        }
    }

    async fn read_bounded_line(&mut self, max_bytes: usize) -> Result<Vec<u8>, LineReadError> {
        match self {
            Self::Plain(r) => read_bounded_line_from(r, max_bytes).await,
            #[cfg(feature = "tls")]
            Self::Tls(r) => read_bounded_line_from(r.as_mut(), max_bytes).await,
        }
    }
}

enum LineReadError {
    Eof,
    Io(std::io::Error),
    TooLarge(usize),
}

async fn read_bounded_line_from<R: AsyncBufReadExt + Unpin>(
    reader: &mut R,
    max_bytes: usize,
) -> Result<Vec<u8>, LineReadError> {
    let mut out = Vec::new();
    loop {
        let available = reader.fill_buf().await.map_err(LineReadError::Io)?;
        if available.is_empty() {
            // Treat mid-line EOF (before `\n`) as Eof so pooled connections transparently
            // reconnect and retry instead of failing with a JSON Decode error.
            return Err(LineReadError::Eof);
        }
        if let Some(pos) = available.iter().position(|&b| b == b'\n') {
            if out.len().saturating_add(pos) > max_bytes {
                return Err(LineReadError::TooLarge(max_bytes));
            }
            out.extend_from_slice(&available[..pos]);
            reader.consume(pos + 1);
            if out.last() == Some(&b'\r') {
                out.pop();
            }
            return Ok(out);
        }
        let len = available.len();
        if out.len().saturating_add(len) > max_bytes {
            return Err(LineReadError::TooLarge(max_bytes));
        }
        out.extend_from_slice(available);
        reader.consume(len);
    }
}

struct ElectrumConn {
    stream: ElectrumStream,
}

/// Electrum 1.4 client for Electrs, Fulcrum, and ElectrumX servers.
pub struct ElectrumClient {
    config: ElectrumConfig,
    privacy_tier: PrivacyTier,
    pool: Mutex<Vec<ElectrumConn>>,
    semaphore: Arc<Semaphore>,
    next_id: AtomicU64,
    supports_verbose_tx: AtomicBool,
}

impl fmt::Debug for ElectrumClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ElectrumClient")
            .field("host", &self.config.host)
            .field("port", &self.config.port)
            .field("transport", &self.config.transport)
            .field("network", &self.config.network)
            .field("privacy_tier", &self.privacy_tier)
            .field(
                "supports_verbose_tx",
                &self.supports_verbose_tx.load(Ordering::Relaxed),
            )
            .finish()
    }
}

impl ElectrumClient {
    /// Construct a new [`ElectrumClient`] from [`ElectrumConfig`].
    ///
    /// Validates `.onion` proxy policy and feature availability at construction time;
    /// TCP/TLS connections are established lazily on first RPC and pooled.
    pub fn new(mut config: ElectrumConfig) -> Result<Self, BlockchainError> {
        let trimmed = config.host.trim().to_string();
        if trimmed.is_empty() {
            return Err(BlockchainError::Transport(
                "Electrum host cannot be empty".to_string(),
            ));
        }
        let clean_host = trimmed
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(&trimmed);
        // Reject scheme prefixes, paths, whitespace, or `host:port` strings in `host`
        // (unless the unbracketed host parses as an IP literal, such as IPv6 `::1`),
        // preventing strings like `"node.onion:50001"` from bypassing the `.onion` DNS guard.
        let is_valid_ip = clean_host.parse::<std::net::IpAddr>().is_ok();
        if clean_host.contains("://")
            || clean_host.contains('/')
            || clean_host.chars().any(char::is_whitespace)
            || (!is_valid_ip && clean_host.contains(':'))
        {
            return Err(BlockchainError::Transport(
                "invalid Electrum host: pass bare hostname or IP address without scheme/port"
                    .to_string(),
            ));
        }
        config.host = clean_host.to_string();
        validate_onion_proxy_policy(&config.host, config.socks5_proxy.is_some())?;

        #[cfg(not(feature = "tls"))]
        if matches!(config.transport, ElectrumTransport::Tls(_)) {
            return Err(BlockchainError::Transport(
                "Electrum TLS requires the `tls` feature on pathfinder-net".to_string(),
            ));
        }

        #[cfg(not(feature = "socks"))]
        if config.socks5_proxy.is_some() {
            return Err(BlockchainError::Transport(
                "Electrum SOCKS5 proxy requires the `socks` feature on pathfinder-net".to_string(),
            ));
        }

        let privacy_tier = config.privacy_tier.unwrap_or_else(|| {
            classify_host_privacy_tier(&config.host, PrivacyTier::SelfHostedTor)
        });
        let max_conns = config.max_connections.max(1);

        Ok(Self {
            config,
            privacy_tier,
            pool: Mutex::new(Vec::new()),
            semaphore: Arc::new(Semaphore::new(max_conns)),
            next_id: AtomicU64::new(1),
            supports_verbose_tx: AtomicBool::new(true),
        })
    }

    async fn dial_and_handshake(&self) -> Result<ElectrumConn, BlockchainError> {
        let tcp = match &self.config.socks5_proxy {
            Some(proxy) => {
                #[cfg(feature = "socks")]
                {
                    crate::socks5::connect_socks5(
                        proxy,
                        &self.config.host,
                        self.config.port,
                        self.config.connect_timeout,
                    )
                    .await?
                }
                #[cfg(not(feature = "socks"))]
                {
                    let _ = proxy;
                    return Err(BlockchainError::Transport(
                        "SOCKS5 proxy requires the `socks` feature on pathfinder-net".to_string(),
                    ));
                }
            }
            None => {
                let host = self.config.host.as_str();
                let port = self.config.port;
                tokio::time::timeout(
                    self.config.connect_timeout,
                    TcpStream::connect((host, port)),
                )
                .await
                .map_err(|_| {
                    BlockchainError::Transport(format!(
                        "Electrum TCP connect to {host}:{port} timed out"
                    ))
                })?
                .map_err(|e| {
                    BlockchainError::Transport(format!(
                        "Electrum TCP connect to {host}:{port} failed: {e}"
                    ))
                })?
            }
        };

        let _ = tcp.set_nodelay(true);

        let stream = match &self.config.transport {
            ElectrumTransport::Tcp => ElectrumStream::Plain(BufReader::new(tcp)),
            ElectrumTransport::Tls(verify) => {
                #[cfg(feature = "tls")]
                {
                    let tls_cfg = crate::tls::build_rustls_client_config(verify, &[])?;
                    let connector = tokio_rustls::TlsConnector::from(tls_cfg);
                    let clean_host = self
                        .config
                        .host
                        .strip_prefix('[')
                        .and_then(|s| s.strip_suffix(']'))
                        .unwrap_or(&self.config.host)
                        .to_string();
                    let server_name =
                        rustls_pki_types::ServerName::try_from(clean_host).map_err(|e| {
                            BlockchainError::Transport(format!("invalid TLS server name: {e}"))
                        })?;
                    let tls_stream = tokio::time::timeout(
                        self.config.connect_timeout,
                        connector.connect(server_name, tcp),
                    )
                    .await
                    .map_err(|_| {
                        BlockchainError::Transport("Electrum TLS handshake timed out".to_string())
                    })?
                    .map_err(|e| {
                        BlockchainError::Transport(format!("Electrum TLS handshake failed: {e}"))
                    })?;
                    ElectrumStream::Tls(Box::new(BufReader::new(tls_stream)))
                }
                #[cfg(not(feature = "tls"))]
                {
                    let _ = verify;
                    return Err(BlockchainError::Transport(
                        "Electrum TLS requires the `tls` feature on pathfinder-net".to_string(),
                    ));
                }
            }
        };

        let mut conn = ElectrumConn { stream };

        // Electrum 1.4 protocol version negotiation.
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let req = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "server.version",
            "params": [self.config.client_name, "1.4"],
        });
        let raw_res = self.send_single_on(&mut conn, id, &req).await?;
        let _ = raw_res.map_err(|e| map_electrum_error("server.version", &e))?;

        Ok(conn)
    }

    async fn send_single_on(
        &self,
        conn: &mut ElectrumConn,
        expected_id: u64,
        payload: &Value,
    ) -> Result<Result<Box<RawValue>, ElectrumRpcError>, BlockchainError> {
        let encoded = serde_json::to_vec(payload).map_err(|e| {
            BlockchainError::Decode(format!("failed to encode Electrum request: {e}"))
        })?;

        let max_line = self.config.max_line_bytes.max(1024);
        let exchange = async {
            conn.stream
                .write_line(&encoded)
                .await
                .map_err(|e| BlockchainError::Transport(format!("Electrum write failed: {e}")))?;

            // Skip unsolicited subscription notifications (responses without matching `id`).
            loop {
                let line = match conn.stream.read_bounded_line(max_line).await {
                    Ok(line) => line,
                    Err(LineReadError::Eof) => {
                        return Err(BlockchainError::Transport(
                            "Electrum server closed connection (EOF)".to_string(),
                        ));
                    }
                    Err(LineReadError::Io(e)) => {
                        return Err(BlockchainError::Transport(format!(
                            "Electrum read failed: {e}"
                        )));
                    }
                    Err(LineReadError::TooLarge(limit)) => {
                        return Err(BlockchainError::Decode(format!(
                            "Electrum response line exceeded {limit} bytes"
                        )));
                    }
                };

                let env: ElectrumRawEnvelope = serde_json::from_slice(&line).map_err(|e| {
                    BlockchainError::Decode(format!("malformed Electrum JSON response: {e}"))
                })?;

                if env.id.and_then(|v| v.as_u64()) != Some(expected_id) {
                    if env.method.is_some() {
                        // Asynchronous notification (e.g., `blockchain.headers.subscribe` push).
                        continue;
                    }
                    return Err(BlockchainError::Decode(format!(
                        "Electrum response id mismatch (expected {expected_id})"
                    )));
                }

                if let Some(err) = env.error {
                    return Ok(Err(err));
                }
                let res = env.result.ok_or_else(|| {
                    BlockchainError::Decode("Electrum response missing 'result' field".to_string())
                })?;
                return Ok(Ok(res));
            }
        };

        tokio::time::timeout(self.config.request_timeout, exchange)
            .await
            .map_err(|_| BlockchainError::Transport("Electrum RPC request timed out".to_string()))?
    }

    async fn send_batch_on(
        &self,
        conn: &mut ElectrumConn,
        requests: &[(&str, Vec<Value>)],
    ) -> Result<Vec<Result<Box<RawValue>, ElectrumRpcError>>, BlockchainError> {
        if requests.len() == 1 {
            let id = self.next_id.fetch_add(1, Ordering::Relaxed);
            let req = json!({
                "jsonrpc": "2.0",
                "id": id,
                "method": requests[0].0,
                "params": requests[0].1,
            });
            let single = self.send_single_on(conn, id, &req).await?;
            return Ok(vec![single]);
        }

        let base_id = self
            .next_id
            .fetch_add(requests.len() as u64, Ordering::Relaxed);
        let batch_json: Vec<Value> = requests
            .iter()
            .enumerate()
            .map(|(idx, (method, params))| {
                json!({
                    "jsonrpc": "2.0",
                    "id": base_id + idx as u64,
                    "method": method,
                    "params": params,
                })
            })
            .collect();
        let encoded = serde_json::to_vec(&batch_json).map_err(|e| {
            BlockchainError::Decode(format!("failed to encode Electrum batch: {e}"))
        })?;
        let max_line = self.config.max_line_bytes.saturating_mul(2).max(1024);

        let exchange = async {
            conn.stream.write_line(&encoded).await.map_err(|e| {
                BlockchainError::Transport(format!("Electrum batch write failed: {e}"))
            })?;

            loop {
                let line = match conn.stream.read_bounded_line(max_line).await {
                    Ok(line) => line,
                    Err(LineReadError::Eof) => {
                        return Err(BlockchainError::Transport(
                            "Electrum server closed connection (EOF)".to_string(),
                        ));
                    }
                    Err(LineReadError::Io(e)) => {
                        return Err(BlockchainError::Transport(format!(
                            "Electrum batch read failed: {e}"
                        )));
                    }
                    Err(LineReadError::TooLarge(limit)) => {
                        return Err(BlockchainError::Decode(format!(
                            "Electrum batch response line exceeded {limit} bytes"
                        )));
                    }
                };

                // Skip unsolicited notification objects before the JSON array batch reply.
                let first_non_ws = line.iter().copied().find(|b| !b.is_ascii_whitespace());
                if first_non_ws == Some(b'{')
                    && let Ok(env) = serde_json::from_slice::<ElectrumRawEnvelope>(&line)
                    && env.method.is_some()
                {
                    continue;
                }

                let envelopes: Vec<ElectrumRawEnvelope> =
                    serde_json::from_slice(&line).map_err(|e| {
                        BlockchainError::Decode(format!("malformed Electrum batch JSON: {e}"))
                    })?;

                let mut ordered: Vec<Option<Result<Box<RawValue>, ElectrumRpcError>>> =
                    (0..requests.len()).map(|_| None).collect();

                for env in envelopes {
                    let Some(id) = env.id.and_then(|v| v.as_u64()) else {
                        continue;
                    };
                    if id < base_id {
                        continue;
                    }
                    let Ok(offset) = usize::try_from(id - base_id) else {
                        continue;
                    };
                    if offset >= ordered.len() {
                        continue;
                    }
                    if let Some(err) = env.error {
                        ordered[offset] = Some(Err(err));
                    } else if let Some(res) = env.result {
                        ordered[offset] = Some(Ok(res));
                    }
                }

                let mut out = Vec::with_capacity(requests.len());
                for (idx, slot) in ordered.into_iter().enumerate() {
                    match slot {
                        Some(entry) => out.push(entry),
                        None => out.push(Err(ElectrumRpcError {
                            code: -32603,
                            message: format!("missing Electrum batch entry at index {idx}"),
                        })),
                    }
                }
                return Ok(out);
            }
        };

        tokio::time::timeout(self.config.request_timeout, exchange)
            .await
            .map_err(|_| {
                BlockchainError::Transport("Electrum batch RPC request timed out".to_string())
            })?
    }

    async fn execute_batch(
        &self,
        requests: &[(&str, Vec<Value>)],
    ) -> Result<Vec<Result<Box<RawValue>, ElectrumRpcError>>, BlockchainError> {
        if requests.is_empty() {
            return Ok(Vec::new());
        }
        let _permit = self
            .semaphore
            .acquire()
            .await
            .map_err(|_| BlockchainError::Cancelled)?;

        let reused = {
            let mut pool = self.pool.lock().await;
            pool.pop()
        };

        let mut conn = match reused {
            Some(c) => c,
            None => self.dial_and_handshake().await?,
        };

        match self.send_batch_on(&mut conn, requests).await {
            Ok(res) => {
                let mut pool = self.pool.lock().await;
                if pool.len() < self.config.max_connections.max(1) {
                    pool.push(conn);
                }
                Ok(res)
            }
            Err(BlockchainError::Transport(_)) => {
                // Drop broken connection and transparently reconnect + retry once.
                drop(conn);
                let mut fresh = self.dial_and_handshake().await?;
                let res = self.send_batch_on(&mut fresh, requests).await?;
                let mut pool = self.pool.lock().await;
                if pool.len() < self.config.max_connections.max(1) {
                    pool.push(fresh);
                }
                Ok(res)
            }
            Err(other) => {
                // Drop stream on protocol/decode desync so it is never reused.
                drop(conn);
                Err(other)
            }
        }
    }

    async fn fetch_raw_txs(
        &self,
        txids: &[Txid],
    ) -> Result<HashMap<Txid, Result<Transaction, BlockchainError>>, BlockchainError> {
        let mut out = HashMap::with_capacity(txids.len());
        let batch_size = self.config.max_batch_size.max(1);
        for chunk in txids.chunks(batch_size) {
            let reqs: Vec<(&str, Vec<Value>)> = chunk
                .iter()
                .map(|txid| {
                    (
                        "blockchain.transaction.get",
                        vec![json!(txid.to_string()), json!(false)],
                    )
                })
                .collect();
            let replies = self.execute_batch(&reqs).await?;
            for (&txid, reply) in chunk.iter().zip(replies) {
                let entry = match reply {
                    Ok(raw) => serde_json::from_str::<String>(raw.get())
                        .map_err(|e| {
                            BlockchainError::Decode(format!("invalid raw tx hex for {txid}: {e}"))
                        })
                        .and_then(|hex| {
                            deserialize_hex::<Transaction>(&hex).map_err(|e| {
                                BlockchainError::Decode(format!("failed to decode tx {txid}: {e}"))
                            })
                        })
                        .and_then(|tx| {
                            if tx.compute_txid() != txid {
                                Err(BlockchainError::Decode(format!(
                                    "Electrum txid mismatch: requested {txid}, decoded {}",
                                    tx.compute_txid()
                                )))
                            } else {
                                Ok(tx)
                            }
                        }),
                    Err(e) => Err(map_electrum_error("blockchain.transaction.get", &e)),
                };
                out.insert(txid, entry);
            }
        }
        Ok(out)
    }

    async fn fetch_block_header(&self, height: u32) -> Result<BlockHeader, BlockchainError> {
        let reqs = [("blockchain.block.header", vec![json!(height)])];
        let mut replies = self.execute_batch(&reqs).await?;
        let raw = replies
            .pop()
            .ok_or_else(|| BlockchainError::Transport("empty header reply".to_string()))?
            .map_err(|e| map_electrum_error("blockchain.block.header", &e))?;
        let hex_str: String = serde_json::from_str(raw.get()).map_err(|e| {
            BlockchainError::Decode(format!("invalid block header JSON at height {height}: {e}"))
        })?;
        deserialize_hex::<BlockHeader>(&hex_str).map_err(|e| {
            BlockchainError::Decode(format!("invalid block header hex at height {height}: {e}"))
        })
    }

    async fn resolve_exact_height_for_hash(
        &self,
        estimated_height: u32,
        expected_hash: bitcoin::BlockHash,
    ) -> Result<(u32, u64), BlockchainError> {
        // Check `estimated_height` first, then +-1 to handle tip advancing mid-batch.
        let candidates = [
            Some(estimated_height),
            estimated_height.checked_add(1),
            estimated_height.checked_sub(1),
        ];
        for cand in candidates.into_iter().flatten() {
            if let Ok(hdr) = self.fetch_block_header(cand).await
                && hdr.block_hash() == expected_hash
            {
                return Ok((cand, u64::from(hdr.time)));
            }
        }
        Err(BlockchainError::Decode(format!(
            "could not match Electrum blockhash {expected_hash} near height {estimated_height}"
        )))
    }

    async fn fill_parent_prevouts(
        &self,
        txs: &mut [ResolvedTransaction],
    ) -> Result<(), BlockchainError> {
        let mut parent_set: BTreeSet<Txid> = BTreeSet::new();
        for rtx in txs.iter() {
            if rtx.is_coinbase() {
                continue;
            }
            for inp in &rtx.inputs {
                if inp.prevout.is_none() {
                    parent_set.insert(inp.outpoint.txid);
                }
            }
        }

        if parent_set.is_empty() {
            return Ok(());
        }
        if parent_set.len() > self.config.max_parent_tx_lookups {
            return Err(BlockchainError::Transport(format!(
                "Electrum parent prevout lookup count ({}) exceeds configured cap ({})",
                parent_set.len(),
                self.config.max_parent_tx_lookups
            )));
        }

        let parent_ids: Vec<Txid> = parent_set.into_iter().collect();
        let fetched = self.fetch_raw_txs(&parent_ids).await?;

        for rtx in txs.iter_mut() {
            if rtx.is_coinbase() {
                continue;
            }
            for inp in &mut rtx.inputs {
                if inp.prevout.is_some() {
                    continue;
                }
                match fetched.get(&inp.outpoint.txid) {
                    Some(Ok(ptx)) => {
                        inp.parent_output_count = Some(ptx.output.len());
                        if let Some(txout) = ptx.output.get(inp.outpoint.vout as usize) {
                            inp.prevout = Some(txout.clone());
                        }
                    }
                    Some(Err(BlockchainError::NotFound(_))) | None => {}
                    Some(Err(err)) => return Err(err.clone()),
                }
            }
        }

        Ok(())
    }

    async fn resolve_status_via_scripthash(
        &self,
        txid: &Txid,
        tx: &Transaction,
        tip_height: u32,
    ) -> Result<TxStatus, BlockchainError> {
        let spendable_spk = tx
            .output
            .iter()
            .map(|o| o.script_pubkey.as_script())
            .find(|s| !is_op_return_script(s));

        let Some(spk) = spendable_spk else {
            return Ok(TxStatus::Mempool { first_seen: None });
        };

        let sh = electrum_scripthash(spk);
        let reqs = [("blockchain.scripthash.get_history", vec![json!(sh)])];
        let mut replies = self.execute_batch(&reqs).await?;
        let raw = replies
            .pop()
            .ok_or_else(|| BlockchainError::Transport("empty history reply".to_string()))?
            .map_err(|e| map_electrum_error("blockchain.scripthash.get_history", &e))?;
        let entries: Vec<ElectrumHistoryItem> = serde_json::from_str(raw.get()).map_err(|e| {
            BlockchainError::Decode(format!("invalid scripthash history JSON: {e}"))
        })?;

        let txid_str = txid.to_string();
        if let Some(found) = entries.iter().find(|e| e.tx_hash == txid_str)
            && found.height > 0
        {
            let h = u32::try_from(found.height).map_err(|_| {
                BlockchainError::Decode(format!("invalid block height {}", found.height))
            })?;
            let hdr = self.fetch_block_header(h).await?;
            let confirmations = tip_height.checked_sub(h).map(|d| d.saturating_add(1));
            return Ok(TxStatus::Confirmed {
                block_height: h,
                block_time: u64::from(hdr.time),
                confirmations,
                block_hash: Some(hdr.block_hash()),
            });
        }

        Ok(TxStatus::Mempool { first_seen: None })
    }
}

#[async_trait]
impl BlockchainDataSource for ElectrumClient {
    fn backend_name(&self) -> &'static str {
        "electrum"
    }

    fn network(&self) -> Network {
        self.network_val()
    }

    fn privacy_tier(&self) -> PrivacyTier {
        self.privacy_tier
    }

    fn capabilities(&self) -> DataSourceCapabilities {
        DataSourceCapabilities {
            tx_lookup: true,
            inline_prevouts: false,
            outspend_lookup: true,
            address_history: true,
            mempool_status: true,
            batch_tx_lookup: true,
            batch_outspend_lookup: true,
        }
    }

    async fn get_resolved_transaction(
        &self,
        txid: &Txid,
    ) -> Result<ResolvedTransaction, BlockchainError> {
        let mut results = self.get_resolved_transactions_batch(&[*txid]).await;
        match results.pop() {
            Some((_, res)) => res,
            None => Err(BlockchainError::Transport(
                "empty result from Electrum transaction lookup".to_string(),
            )),
        }
    }

    async fn get_resolved_transactions_batch(
        &self,
        txids: &[Txid],
    ) -> Vec<(Txid, Result<ResolvedTransaction, BlockchainError>)> {
        if txids.is_empty() {
            return Vec::new();
        }

        let batch_size = self.config.max_batch_size.max(1);
        let mut final_out = Vec::with_capacity(txids.len());

        for chunk in txids.chunks(batch_size) {
            let mut try_verbose = self.supports_verbose_tx.load(Ordering::Relaxed);

            let chunk_resolved: Result<
                Vec<(Txid, Result<ResolvedTransaction, BlockchainError>)>,
                BlockchainError,
            > = loop {
                if try_verbose {
                    let mut reqs: Vec<(&str, Vec<Value>)> = Vec::with_capacity(chunk.len() + 1);
                    for txid in chunk {
                        reqs.push((
                            "blockchain.transaction.get",
                            vec![json!(txid.to_string()), json!(true)],
                        ));
                    }
                    reqs.push(("blockchain.headers.subscribe", Vec::new()));

                    let replies = match self.execute_batch(&reqs).await {
                        Ok(r) => r,
                        Err(e) => break Err(e),
                    };

                    let (tx_replies, tip_reply) = replies.split_at(chunk.len());
                    let verbose_rejected = tx_replies
                        .iter()
                        .any(|r| matches!(r, Err(e) if is_verbose_unsupported(e)));
                    if verbose_rejected {
                        self.supports_verbose_tx.store(false, Ordering::Relaxed);
                        try_verbose = false;
                        continue;
                    }

                    let tip_height: Result<u32, BlockchainError> = match tip_reply.first() {
                        Some(Ok(raw)) => serde_json::from_str::<ElectrumHeaderTip>(raw.get())
                            .map(|t| t.height)
                            .map_err(|e| {
                                BlockchainError::Decode(format!(
                                    "invalid Electrum headers.subscribe JSON: {e}"
                                ))
                            }),
                        Some(Err(err)) => {
                            Err(map_electrum_error("blockchain.headers.subscribe", err))
                        }
                        None => Err(BlockchainError::Transport(
                            "missing blockchain.headers.subscribe reply in Electrum batch"
                                .to_string(),
                        )),
                    };

                    let mut ok_indices = Vec::new();
                    let mut ok_txs = Vec::new();
                    let mut slots: Vec<(
                        Txid,
                        Option<Result<ResolvedTransaction, BlockchainError>>,
                    )> = Vec::with_capacity(chunk.len());

                    for (idx, (&txid, reply)) in chunk.iter().zip(tx_replies).enumerate() {
                        match reply {
                            Ok(raw) => {
                                let parsed_verbose =
                                    serde_json::from_str::<ElectrumVerboseTx>(raw.get());
                                let res = match parsed_verbose {
                                    Ok(vtx) => {
                                        let built: Result<ResolvedTransaction, BlockchainError> =
                                            async {
                                                let tx: Transaction =
                                                    deserialize_hex(&vtx.hex).map_err(|e| {
                                                        BlockchainError::Decode(format!(
                                                            "failed to decode Electrum tx {txid}: {e}"
                                                        ))
                                                    })?;
                                                if tx.compute_txid() != txid {
                                                    return Err(BlockchainError::Decode(format!(
                                                        "Electrum txid mismatch: requested {txid}, decoded {}",
                                                        tx.compute_txid()
                                                    )));
                                                }
                                                let status = if let Some(confs) = vtx.confirmations
                                                    && confs > 0
                                                {
                                                    let tip = tip_height.as_ref().copied().map_err(
                                                        Clone::clone,
                                                    )?;
                                                    let est_height =
                                                        tip.saturating_sub(confs.saturating_sub(1));
                                                    let (height, btime) = if let Some(bh) =
                                                        vtx.blockhash
                                                    {
                                                        // Never pair an unverified estimated height with `Some(bh)`,
                                                        // which could poison downstream reorg-aware caches.
                                                        let (exact_h, hdr_t) = self
                                                            .resolve_exact_height_for_hash(
                                                                est_height, bh,
                                                            )
                                                            .await?;
                                                        (exact_h, vtx.blocktime.unwrap_or(hdr_t))
                                                    } else {
                                                        (
                                                            est_height,
                                                            vtx.blocktime
                                                                .or(vtx.time)
                                                                .unwrap_or(0),
                                                        )
                                                    };
                                                    TxStatus::Confirmed {
                                                        block_height: height,
                                                        block_time: btime,
                                                        confirmations: Some(confs),
                                                        block_hash: vtx.blockhash,
                                                    }
                                                } else {
                                                    TxStatus::Mempool {
                                                        first_seen: vtx.time,
                                                    }
                                                };
                                                let prevouts = vec![None; tx.input.len()];
                                                Ok(ResolvedTransaction::from_tx_and_prevouts(
                                                    tx,
                                                    prevouts,
                                                    status,
                                                    self.config.network,
                                                ))
                                            }
                                            .await;
                                        built
                                    }
                                    Err(e) => Err(BlockchainError::Decode(format!(
                                        "invalid Electrum verbose tx JSON for {txid}: {e}"
                                    ))),
                                };
                                match res {
                                    Ok(rtx) => {
                                        ok_indices.push(idx);
                                        ok_txs.push(rtx);
                                        slots.push((txid, None));
                                    }
                                    Err(e) => slots.push((txid, Some(Err(e)))),
                                }
                            }
                            Err(e) => {
                                slots.push((
                                    txid,
                                    Some(Err(map_electrum_error("blockchain.transaction.get", e))),
                                ));
                            }
                        }
                    }

                    if let Err(err) = self.fill_parent_prevouts(&mut ok_txs).await {
                        for &idx in &ok_indices {
                            slots[idx].1 = Some(Err(err.clone()));
                        }
                    } else {
                        for (idx, rtx) in ok_indices.into_iter().zip(ok_txs) {
                            slots[idx].1 = Some(Ok(rtx));
                        }
                    }

                    break Ok(slots
                        .into_iter()
                        .map(|(txid, slot)| {
                            (
                                txid,
                                slot.unwrap_or_else(|| {
                                    Err(BlockchainError::Transport(
                                        "missing Electrum resolved slot".to_string(),
                                    ))
                                }),
                            )
                        })
                        .collect());
                } else {
                    // Raw-only fallback (minimal Electrs builds without verbose tx support).
                    let tip_height = self.get_tip_height().await.unwrap_or(0);
                    let raw_map = match self.fetch_raw_txs(chunk).await {
                        Ok(m) => m,
                        Err(e) => break Err(e),
                    };

                    let mut ok_indices = Vec::new();
                    let mut ok_txs = Vec::new();
                    let mut slots: Vec<(
                        Txid,
                        Option<Result<ResolvedTransaction, BlockchainError>>,
                    )> = Vec::with_capacity(chunk.len());

                    for (idx, &txid) in chunk.iter().enumerate() {
                        match raw_map.get(&txid) {
                            Some(Ok(tx)) => {
                                let status = match self
                                    .resolve_status_via_scripthash(&txid, tx, tip_height)
                                    .await
                                {
                                    Ok(st) => st,
                                    Err(e) => {
                                        slots.push((txid, Some(Err(e))));
                                        continue;
                                    }
                                };
                                let prevouts = vec![None; tx.input.len()];
                                ok_indices.push(idx);
                                ok_txs.push(ResolvedTransaction::from_tx_and_prevouts(
                                    tx.clone(),
                                    prevouts,
                                    status,
                                    self.config.network,
                                ));
                                slots.push((txid, None));
                            }
                            Some(Err(e)) => slots.push((txid, Some(Err(e.clone())))),
                            None => slots.push((
                                txid,
                                Some(Err(BlockchainError::NotFound(format!(
                                    "tx {txid} missing from Electrum response"
                                )))),
                            )),
                        }
                    }

                    if let Err(err) = self.fill_parent_prevouts(&mut ok_txs).await {
                        for &idx in &ok_indices {
                            slots[idx].1 = Some(Err(err.clone()));
                        }
                    } else {
                        for (idx, rtx) in ok_indices.into_iter().zip(ok_txs) {
                            slots[idx].1 = Some(Ok(rtx));
                        }
                    }

                    break Ok(slots
                        .into_iter()
                        .map(|(txid, slot)| {
                            (
                                txid,
                                slot.unwrap_or_else(|| {
                                    Err(BlockchainError::Transport(
                                        "missing Electrum resolved slot".to_string(),
                                    ))
                                }),
                            )
                        })
                        .collect());
                }
            };

            match chunk_resolved {
                Ok(items) => final_out.extend(items),
                Err(err) => {
                    for &txid in chunk {
                        final_out.push((txid, Err(err.clone())));
                    }
                }
            }
        }

        final_out
    }

    async fn get_outspend(&self, outpoint: &OutPoint) -> Result<OutspendStatus, BlockchainError> {
        let outspends = self.get_tx_outspends(&outpoint.txid, None).await?;
        outspends
            .into_iter()
            .nth(outpoint.vout as usize)
            .ok_or_else(|| {
                BlockchainError::NotFound(format!(
                    "vout {} out of bounds for transaction {}",
                    outpoint.vout, outpoint.txid
                ))
            })
    }

    async fn get_tx_outspends(
        &self,
        txid: &Txid,
        output_scripts: Option<&[ScriptBuf]>,
    ) -> Result<Vec<OutspendStatus>, BlockchainError> {
        let owned_scripts: Vec<ScriptBuf>;
        let scripts: &[ScriptBuf] = match output_scripts {
            Some(s) => s,
            None => {
                let mut raw = self.fetch_raw_txs(&[*txid]).await?;
                let tx = raw.remove(txid).ok_or_else(|| {
                    BlockchainError::NotFound(format!("transaction {txid} not found"))
                })??;
                owned_scripts = tx.output.into_iter().map(|o| o.script_pubkey).collect();
                &owned_scripts
            }
        };

        let mut statuses = vec![OutspendStatus::Unspent; scripts.len()];
        if scripts.is_empty() {
            return Ok(statuses);
        }

        // Map each unique spendable scripthash to the list of vouts using it.
        let mut sh_to_vouts: BTreeMap<String, Vec<u32>> = BTreeMap::new();
        for (vout_idx, spk) in scripts.iter().enumerate() {
            if is_op_return_script(spk.as_script()) {
                continue;
            }
            let Ok(vout) = u32::try_from(vout_idx) else {
                continue;
            };
            let sh = electrum_scripthash(spk.as_script());
            sh_to_vouts.entry(sh).or_default().push(vout);
        }

        if sh_to_vouts.is_empty() {
            return Ok(statuses);
        }

        let unique_shs: Vec<String> = sh_to_vouts.keys().cloned().collect();
        let txid_str = txid.to_string();

        // Fast path: check `listunspent` first so unspent outputs (even on heavily reused
        // exchange addresses) resolve immediately with zero history scanning.
        let mut unspent_vouts: BTreeSet<u32> = BTreeSet::new();
        let batch_size = self.config.max_batch_size.max(1);
        for chunk in unique_shs.chunks(batch_size) {
            let reqs: Vec<(&str, Vec<Value>)> = chunk
                .iter()
                .map(|sh| ("blockchain.scripthash.listunspent", vec![json!(sh)]))
                .collect();
            let replies = self.execute_batch(&reqs).await?;
            for (sh, reply) in chunk.iter().zip(replies) {
                let raw = reply
                    .map_err(|e| map_electrum_error("blockchain.scripthash.listunspent", &e))?;
                let items: Vec<ElectrumUnspentItem> =
                    serde_json::from_str(raw.get()).map_err(|e| {
                        BlockchainError::Decode(format!("invalid listunspent JSON for {sh}: {e}"))
                    })?;
                for item in items {
                    if item.tx_hash == txid_str {
                        unspent_vouts.insert(item.tx_pos);
                    }
                }
            }
        }

        // Only query full scripthash history for scripthashes that have at least one spent vout.
        let mut need_history_shs: Vec<String> = Vec::new();
        let mut spent_target_vouts: BTreeSet<u32> = BTreeSet::new();
        for (sh, vouts) in &sh_to_vouts {
            let mut sh_has_spent = false;
            for &vout in vouts {
                if !unspent_vouts.contains(&vout) {
                    spent_target_vouts.insert(vout);
                    sh_has_spent = true;
                }
            }
            if sh_has_spent {
                need_history_shs.push(sh.clone());
            }
        }

        if need_history_shs.is_empty() {
            return Ok(statuses);
        }

        // Gather candidate spending transactions across all needed scripthashes.
        let mut candidates: BTreeMap<Txid, i64> = BTreeMap::new();
        for chunk in need_history_shs.chunks(batch_size) {
            let reqs: Vec<(&str, Vec<Value>)> = chunk
                .iter()
                .map(|sh| ("blockchain.scripthash.get_history", vec![json!(sh)]))
                .collect();
            let replies = self.execute_batch(&reqs).await?;
            for (sh, reply) in chunk.iter().zip(replies) {
                let raw = reply
                    .map_err(|e| map_electrum_error("blockchain.scripthash.get_history", &e))?;
                let entries: Vec<ElectrumHistoryItem> =
                    serde_json::from_str(raw.get()).map_err(|e| {
                        BlockchainError::Decode(format!("invalid get_history JSON for {sh}: {e}"))
                    })?;

                let parent_entry_height = entries
                    .iter()
                    .find(|e| e.tx_hash == txid_str)
                    .map(|e| e.height);

                let mut sh_candidates = Vec::new();
                for entry in entries {
                    if entry.tx_hash == txid_str {
                        continue;
                    }
                    // A spending tx cannot be confirmed earlier than its funding tx, and an
                    // unconfirmed funding tx (`height <= 0`) can only be spent in the mempool.
                    match parent_entry_height {
                        Some(ph) if ph > 0 && entry.height > 0 && entry.height < ph => continue,
                        Some(ph) if ph <= 0 && entry.height > 0 => continue,
                        _ => {}
                    }
                    let cand_txid = Txid::from_str(&entry.tx_hash).map_err(|e| {
                        BlockchainError::Decode(format!(
                            "invalid txid '{}' in Electrum history: {e}",
                            entry.tx_hash
                        ))
                    })?;
                    sh_candidates.push((cand_txid, entry.height));
                }

                if sh_candidates.len() > self.config.max_scripthash_history_scan {
                    return Err(BlockchainError::Transport(format!(
                        "Electrum scripthash {sh} has {} candidate transactions exceeding scan cap ({})",
                        sh_candidates.len(),
                        self.config.max_scripthash_history_scan
                    )));
                }

                for (cand_txid, height) in sh_candidates {
                    candidates.insert(cand_txid, height);
                }
            }
        }

        if candidates.len() > self.config.max_scripthash_history_scan {
            return Err(BlockchainError::Transport(format!(
                "Electrum outspend lookup for {txid} has {} combined candidate transactions exceeding scan cap ({})",
                candidates.len(),
                self.config.max_scripthash_history_scan
            )));
        }

        let cand_ids: Vec<Txid> = candidates.keys().copied().collect();
        let cand_txs = self.fetch_raw_txs(&cand_ids).await?;

        let mut first_cand_error: Option<BlockchainError> = None;
        let mut matched_vouts: BTreeSet<u32> = BTreeSet::new();

        for (cand_txid, height) in candidates {
            let cand_tx = match cand_txs.get(&cand_txid) {
                Some(Ok(tx)) => tx,
                Some(Err(err)) => {
                    if first_cand_error.is_none() {
                        first_cand_error = Some(err.clone());
                    }
                    continue;
                }
                None => continue,
            };
            let block_height = if height > 0 {
                u32::try_from(height).ok()
            } else {
                None
            };
            for (vin_idx, txin) in cand_tx.input.iter().enumerate() {
                if txin.previous_output.txid == *txid
                    && spent_target_vouts.contains(&txin.previous_output.vout)
                    && let Ok(vin) = u32::try_from(vin_idx)
                    && let Some(slot) = statuses.get_mut(txin.previous_output.vout as usize)
                {
                    *slot = OutspendStatus::Spent {
                        txid: cand_txid,
                        vin,
                        block_height,
                    };
                    matched_vouts.insert(txin.previous_output.vout);
                }
            }
        }

        // Never report a spent vout as `Unspent` when a candidate fetch failed to inspect it.
        if let Some(err) = first_cand_error
            && spent_target_vouts
                .iter()
                .any(|v| !matched_vouts.contains(v))
        {
            return Err(err);
        }

        Ok(statuses)
    }

    async fn get_script_history(
        &self,
        script_pubkey: &Script,
        limit: usize,
        cursor: Option<&str>,
    ) -> Result<ScriptHistoryPage, BlockchainError> {
        let offset: usize = match cursor {
            None => 0,
            Some(c) => {
                let raw = c.trim().strip_prefix("offset:").ok_or_else(|| {
                    BlockchainError::Decode(format!(
                        "invalid Electrum history cursor '{c}' (expected 'offset:<n>')"
                    ))
                })?;
                raw.parse::<usize>().map_err(|_| {
                    BlockchainError::Decode(format!("invalid Electrum history offset '{c}'"))
                })?
            }
        };

        let sh = electrum_scripthash(script_pubkey);
        let reqs = [("blockchain.scripthash.get_history", vec![json!(sh)])];
        let mut replies = self.execute_batch(&reqs).await?;
        let raw = replies
            .pop()
            .ok_or_else(|| BlockchainError::Transport("empty Electrum history reply".to_string()))?
            .map_err(|e| map_electrum_error("blockchain.scripthash.get_history", &e))?;
        let entries: Vec<ElectrumHistoryItem> = serde_json::from_str(raw.get())
            .map_err(|e| BlockchainError::Decode(format!("invalid Electrum history JSON: {e}")))?;

        // Deduplicate `tx_hash` entries (some Electrum servers emit duplicates on self-spends),
        // keeping confirmed height when mixed with an unconfirmed entry.
        let mut deduped: BTreeMap<Txid, i64> = BTreeMap::new();
        for entry in entries {
            let txid = Txid::from_str(&entry.tx_hash).map_err(|e| {
                BlockchainError::Decode(format!("invalid txid in Electrum history: {e}"))
            })?;
            deduped
                .entry(txid)
                .and_modify(|h| {
                    if entry.height > 0 && (*h <= 0 || entry.height > *h) {
                        *h = entry.height;
                    }
                })
                .or_insert(entry.height);
        }
        let mut parsed: Vec<(i64, Txid)> = deduped.into_iter().map(|(t, h)| (h, t)).collect();

        // Canonical order matching Esplora: mempool (`height <= 0`) first, then confirmed
        // newest-first (`height` descending), tie-broken deterministically by `Txid`.
        parsed.sort_by(|(ha, ta), (hb, tb)| {
            let a_unconf = *ha <= 0;
            let b_unconf = *hb <= 0;
            match (a_unconf, b_unconf) {
                (true, false) => std::cmp::Ordering::Less,
                (false, true) => std::cmp::Ordering::Greater,
                (true, true) => ta.cmp(tb),
                (false, false) => hb.cmp(ha).then_with(|| ta.cmp(tb)),
            }
        });

        let total = parsed.len();
        if offset >= total || limit == 0 {
            let truncated = offset < total && limit == 0;
            return Ok(ScriptHistoryPage {
                txids: Vec::new(),
                next_cursor: truncated.then(|| format!("offset:{offset}")),
                truncated,
            });
        }

        let end = offset.saturating_add(limit).min(total);
        let txids: Vec<Txid> = parsed[offset..end].iter().map(|(_, t)| *t).collect();
        let truncated = end < total;
        let next_cursor = truncated.then(|| format!("offset:{end}"));

        Ok(ScriptHistoryPage {
            txids,
            next_cursor,
            truncated,
        })
    }

    async fn get_tip_height(&self) -> Result<u32, BlockchainError> {
        let reqs = [("blockchain.headers.subscribe", Vec::new())];
        let mut replies = self.execute_batch(&reqs).await?;
        let raw = replies
            .pop()
            .ok_or_else(|| BlockchainError::Transport("empty tip height reply".to_string()))?
            .map_err(|e| map_electrum_error("blockchain.headers.subscribe", &e))?;
        let tip: ElectrumHeaderTip = serde_json::from_str(raw.get()).map_err(|e| {
            BlockchainError::Decode(format!("invalid Electrum headers.subscribe JSON: {e}"))
        })?;
        Ok(tip.height)
    }
}

impl ElectrumClient {
    const fn network_val(&self) -> Network {
        self.config.network
    }
}

fn is_verbose_unsupported(err: &ElectrumRpcError) -> bool {
    let lower = err.message.to_ascii_lowercase();
    lower.contains("verbose")
        || lower.contains("not supported")
        || lower.contains("unsupported")
        || err.code == -32601
}

fn map_electrum_error(method: &str, err: &ElectrumRpcError) -> BlockchainError {
    let lower = err.message.to_ascii_lowercase();
    if lower.contains("not found")
        || lower.contains("no such mempool")
        || lower.contains("missing transaction")
        || err.code == -5
    {
        return BlockchainError::NotFound(format!("{method}: {}", err.message));
    }
    BlockchainError::Transport(format!(
        "{method} Electrum error {}: {}",
        err.code, err.message
    ))
}

#[derive(Debug, Deserialize)]
struct ElectrumRpcError {
    code: i64,
    message: String,
}

#[derive(Debug, Deserialize)]
struct ElectrumRawEnvelope {
    #[serde(default)]
    id: Option<Value>,
    #[serde(default)]
    method: Option<String>,
    #[serde(default)]
    result: Option<Box<RawValue>>,
    #[serde(default)]
    error: Option<ElectrumRpcError>,
}

#[derive(Debug, Deserialize)]
struct ElectrumHeaderTip {
    height: u32,
}

#[derive(Debug, Deserialize)]
struct ElectrumVerboseTx {
    hex: String,
    #[serde(default)]
    confirmations: Option<u32>,
    #[serde(default)]
    blockhash: Option<bitcoin::BlockHash>,
    #[serde(default)]
    blocktime: Option<u64>,
    #[serde(default)]
    time: Option<u64>,
}

#[derive(Debug, Deserialize)]
struct ElectrumHistoryItem {
    tx_hash: String,
    height: i64,
}

#[derive(Debug, Deserialize)]
struct ElectrumUnspentItem {
    tx_hash: String,
    tx_pos: u32,
}
