//! Sovereign Bitcoin Core JSON-RPC 2.0 client implementing [`BlockchainDataSource`].
//!
//! Uses `getrawtransaction(txid, 2)` for single-call inline prevout resolution on Core v24+,
//! automatically downgrades to `verbosity = 1` + batched parent lookups (with `gettxout`
//! fallback for unspent mempool prevouts on `txindex=0` nodes), reloads `.cookie` files
//! transparently on `401` after node restarts, and batches lookups via JSON-RPC arrays.

use std::collections::{BTreeSet, HashMap, VecDeque};
use std::fmt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use bitcoin::consensus::encode::deserialize_hex;
use bitcoin::{Amount, BlockHash, Network, ScriptBuf, Transaction, TxOut, Txid};
use pathfinder_core::{
    BlockchainDataSource, BlockchainError, DataSourceCapabilities, PrivacyTier,
    ResolvedTransaction, TxStatus,
};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::value::RawValue;
use serde_json::{Value, json};
use tokio::sync::Mutex;
use url::Url;

use crate::ratelimit::parse_retry_after_ms;
use crate::transport::{
    DEFAULT_CONNECT_TIMEOUT, DEFAULT_MAX_BATCH_RESPONSE_BYTES, DEFAULT_MAX_CONCURRENCY,
    DEFAULT_MAX_RESPONSE_BYTES, DEFAULT_REQUEST_TIMEOUT, Socks5Config, TlsVerify,
    build_http_client, classify_host_privacy_tier, decode_hex, parse_btc_raw_to_sats,
    read_bounded_body, redact_url, sanitize_reqwest_error,
};

/// Maximum number of `BlockHash -> (height, time)` entries retained in the immutable header cache.
const MAX_HEADER_MEMO_ENTRIES: usize = 1_024;

/// Default maximum JSON-RPC requests packed into one HTTP batch array.
pub const DEFAULT_RPC_MAX_BATCH_SIZE: usize = 64;

/// Authentication mechanism for [`BitcoinRpcClient`].
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum RpcAuth {
    /// Static `rpcuser` / `rpcpassword` HTTP Basic authentication.
    UserPass {
        /// Bitcoin Core `rpcuser`.
        username: String,
        /// Bitcoin Core `rpcpassword` (redacted in `Debug` output).
        password: String,
    },
    /// Bitcoin Core `.cookie` file path (auto-reloaded on HTTP `401` when `bitcoind` restarts).
    CookieFile(PathBuf),
    /// No HTTP authentication header (for trusted local reverse proxies or test mocks).
    None,
}

impl fmt::Debug for RpcAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UserPass { username, .. } => f
                .debug_struct("RpcAuth::UserPass")
                .field("username", username)
                .field("password", &"[REDACTED]")
                .finish(),
            Self::CookieFile(path) => f.debug_tuple("RpcAuth::CookieFile").field(path).finish(),
            Self::None => f.write_str("RpcAuth::None"),
        }
    }
}

/// Configuration for [`BitcoinRpcClient`].
#[derive(Clone)]
pub struct BitcoinRpcConfig {
    /// Full RPC endpoint URL (for example, `"http://127.0.0.1:8332"`).
    pub url: String,
    /// Authentication method (`.cookie` file, username/password, or none).
    pub auth: RpcAuth,
    /// Expected Bitcoin network.
    pub network: Network,
    /// Optional explicit [`PrivacyTier`] override; auto-classified from URL when `None`.
    pub privacy_tier: Option<PrivacyTier>,
    /// TCP/TLS connection timeout.
    pub connect_timeout: Duration,
    /// Per-request HTTP timeout.
    pub request_timeout: Duration,
    /// Maximum JSON-RPC requests sent in one HTTP batch array.
    pub max_batch_size: usize,
    /// Maximum concurrent fallback requests when resolving parent prevouts.
    pub max_concurrency: usize,
    /// Maximum HTTP response size for single JSON-RPC calls (bytes).
    pub max_response_bytes: usize,
    /// Maximum HTTP response size for batched JSON-RPC calls (bytes).
    pub max_batch_response_bytes: usize,
    /// Optional SOCKS5 proxy (required when connecting to a `.onion` RPC host).
    pub socks5_proxy: Option<Socks5Config>,
    /// TLS certificate verification policy for `https://` RPC URLs.
    pub tls_verify: TlsVerify,
}

impl BitcoinRpcConfig {
    /// Construct a [`BitcoinRpcConfig`] with sovereign-safe defaults.
    #[must_use]
    pub fn new(url: impl Into<String>, auth: RpcAuth, network: Network) -> Self {
        Self {
            url: url.into(),
            auth,
            network,
            privacy_tier: None,
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            request_timeout: DEFAULT_REQUEST_TIMEOUT,
            max_batch_size: DEFAULT_RPC_MAX_BATCH_SIZE,
            max_concurrency: DEFAULT_MAX_CONCURRENCY,
            max_response_bytes: DEFAULT_MAX_RESPONSE_BYTES,
            max_batch_response_bytes: DEFAULT_MAX_BATCH_RESPONSE_BYTES,
            socks5_proxy: None,
            tls_verify: TlsVerify::SystemWebPki,
        }
    }

    /// Override the auto-classified [`PrivacyTier`].
    #[must_use]
    pub const fn with_privacy_tier(mut self, tier: PrivacyTier) -> Self {
        self.privacy_tier = Some(tier);
        self
    }

    /// Configure a SOCKS5 proxy (for Tor `.onion` or tunneled RPC endpoints).
    #[must_use]
    pub fn with_socks5_proxy(mut self, proxy: Socks5Config) -> Self {
        self.socks5_proxy = Some(proxy);
        self
    }

    /// Configure the TLS verification policy for `https://` endpoints.
    #[must_use]
    pub fn with_tls_verify(mut self, verify: TlsVerify) -> Self {
        self.tls_verify = verify;
        self
    }

    /// Override connection and request timeouts.
    #[must_use]
    pub const fn with_timeouts(mut self, connect: Duration, request: Duration) -> Self {
        self.connect_timeout = connect;
        self.request_timeout = request;
        self
    }

    /// Override the maximum JSON-RPC batch array size.
    #[must_use]
    pub const fn with_max_batch_size(mut self, max_batch_size: usize) -> Self {
        self.max_batch_size = max_batch_size;
        self
    }

    /// Override the maximum single-response byte cap.
    #[must_use]
    pub const fn with_max_response_bytes(mut self, max_bytes: usize) -> Self {
        self.max_response_bytes = max_bytes;
        self
    }
}

impl fmt::Debug for BitcoinRpcConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BitcoinRpcConfig")
            .field("url", &redact_url(&self.url))
            .field("auth", &self.auth)
            .field("network", &self.network)
            .field("privacy_tier", &self.privacy_tier)
            .field("connect_timeout", &self.connect_timeout)
            .field("request_timeout", &self.request_timeout)
            .field("max_batch_size", &self.max_batch_size)
            .field("max_concurrency", &self.max_concurrency)
            .field("socks5_proxy", &self.socks5_proxy)
            .field("tls_verify", &self.tls_verify)
            .finish()
    }
}

#[derive(Debug, Default)]
struct HeaderMemo {
    map: HashMap<BlockHash, (u32, u64)>,
    order: VecDeque<BlockHash>,
}

impl HeaderMemo {
    fn get(&self, hash: &BlockHash) -> Option<(u32, u64)> {
        self.map.get(hash).copied()
    }

    fn insert(&mut self, hash: BlockHash, height: u32, time: u64) {
        if let std::collections::hash_map::Entry::Occupied(mut e) = self.map.entry(hash) {
            e.insert((height, time));
            return;
        }
        while self.map.len() >= MAX_HEADER_MEMO_ENTRIES {
            if let Some(oldest) = self.order.pop_front() {
                self.map.remove(&oldest);
            } else {
                break;
            }
        }
        self.map.insert(hash, (height, time));
        self.order.push_back(hash);
    }
}

/// Sovereign Bitcoin Core JSON-RPC 2.0 client.
pub struct BitcoinRpcClient {
    endpoint: Url,
    auth: RpcAuth,
    cookie_cache: Mutex<Option<(String, String)>>,
    network: Network,
    privacy_tier: PrivacyTier,
    http: reqwest::Client,
    max_batch_size: usize,
    max_response_bytes: usize,
    max_batch_response_bytes: usize,
    supports_verbosity_2: AtomicBool,
    header_memo: Mutex<HeaderMemo>,
}

impl fmt::Debug for BitcoinRpcClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BitcoinRpcClient")
            .field("endpoint", &redact_url(self.endpoint.as_str()))
            .field("auth", &self.auth)
            .field("network", &self.network)
            .field("privacy_tier", &self.privacy_tier)
            .field("max_batch_size", &self.max_batch_size)
            .field(
                "supports_verbosity_2",
                &self.supports_verbosity_2.load(Ordering::Relaxed),
            )
            .finish()
    }
}

impl BitcoinRpcClient {
    /// Build a new [`BitcoinRpcClient`] from [`BitcoinRpcConfig`].
    pub fn new(config: BitcoinRpcConfig) -> Result<Self, BlockchainError> {
        let endpoint = Url::parse(&config.url).map_err(|e| {
            BlockchainError::Transport(format!(
                "invalid Bitcoin Core RPC URL '{}': {e}",
                redact_url(&config.url)
            ))
        })?;
        if !matches!(endpoint.scheme(), "http" | "https") {
            return Err(BlockchainError::Transport(format!(
                "unsupported Bitcoin Core RPC URL scheme '{}'; expected http or https",
                endpoint.scheme()
            )));
        }

        let host = endpoint.host_str().unwrap_or("");
        let privacy_tier = config
            .privacy_tier
            .unwrap_or_else(|| classify_host_privacy_tier(host, PrivacyTier::SelfHostedTor));

        let http = build_http_client(
            &endpoint,
            config.connect_timeout,
            config.request_timeout,
            config.socks5_proxy.as_ref(),
            &config.tls_verify,
        )?;

        Ok(Self {
            endpoint,
            auth: config.auth,
            cookie_cache: Mutex::new(None),
            network: config.network,
            privacy_tier,
            http,
            max_batch_size: config.max_batch_size.max(1),
            max_response_bytes: config.max_response_bytes.max(1024),
            max_batch_response_bytes: config.max_batch_response_bytes.max(4096),
            supports_verbosity_2: AtomicBool::new(true),
            header_memo: Mutex::new(HeaderMemo::default()),
        })
    }

    /// Query `getblockchaininfo` and verify Bitcoin Core's active chain matches [`Self::network`].
    pub async fn verify_network(&self) -> Result<(), BlockchainError> {
        let info: RpcBlockchainInfo = self.rpc_call("getblockchaininfo", Vec::new()).await?;
        let expected = match self.network {
            Network::Bitcoin => "main",
            Network::Testnet => "test",
            Network::Testnet4 => "testnet4",
            Network::Signet => "signet",
            Network::Regtest => "regtest",
        };
        if info.chain != expected {
            return Err(BlockchainError::Transport(format!(
                "Bitcoin Core chain '{}' does not match configured network {:?} (expected '{}')",
                info.chain, self.network, expected
            )));
        }
        Ok(())
    }

    async fn resolve_auth(
        &self,
        force_reload_cookie: bool,
    ) -> Result<Option<(String, String)>, BlockchainError> {
        match &self.auth {
            RpcAuth::None => Ok(None),
            RpcAuth::UserPass { username, password } => {
                Ok(Some((username.clone(), password.clone())))
            }
            RpcAuth::CookieFile(path) => {
                let mut cache = self.cookie_cache.lock().await;
                if !force_reload_cookie && let Some(ref creds) = *cache {
                    return Ok(Some(creds.clone()));
                }
                let raw = tokio::fs::read_to_string(path).await.map_err(|e| {
                    BlockchainError::AuthFailed(format!(
                        "failed to read Bitcoin Core cookie file '{}': {e}",
                        path.display()
                    ))
                })?;
                let trimmed = raw.trim();
                let Some((user, pass)) = trimmed.split_once(':') else {
                    return Err(BlockchainError::AuthFailed(
                        "Bitcoin Core cookie file does not contain 'user:password' format"
                            .to_string(),
                    ));
                };
                let creds = (user.to_string(), pass.to_string());
                *cache = Some(creds.clone());
                Ok(Some(creds))
            }
        }
    }

    async fn post_rpc_bytes(
        &self,
        body: Vec<u8>,
        max_bytes: usize,
    ) -> Result<Vec<u8>, BlockchainError> {
        let mut reloaded_cookie = false;
        loop {
            let creds = self.resolve_auth(reloaded_cookie).await?;
            let mut req = self
                .http
                .post(self.endpoint.clone())
                .header(reqwest::header::CONTENT_TYPE, "application/json")
                .body(body.clone());
            if let Some((ref user, ref pass)) = creds {
                req = req.basic_auth(user, Some(pass));
            }

            let resp = req
                .send()
                .await
                .map_err(|e| BlockchainError::Transport(sanitize_reqwest_error(&e)))?;

            let status = resp.status();
            if status == reqwest::StatusCode::UNAUTHORIZED {
                // Bitcoin Core rotates its `.cookie` file on restart; reload once before failing.
                if matches!(self.auth, RpcAuth::CookieFile(_)) && !reloaded_cookie {
                    reloaded_cookie = true;
                    continue;
                }
                return Err(BlockchainError::AuthFailed(
                    "Bitcoin Core RPC returned HTTP 401 Unauthorized".to_string(),
                ));
            }
            if status == reqwest::StatusCode::FORBIDDEN {
                return Err(BlockchainError::AuthFailed(
                    "Bitcoin Core RPC returned HTTP 403 Forbidden".to_string(),
                ));
            }
            if status == reqwest::StatusCode::TOO_MANY_REQUESTS {
                let retry_after_ms = resp
                    .headers()
                    .get(reqwest::header::RETRY_AFTER)
                    .and_then(|v| v.to_str().ok())
                    .and_then(parse_retry_after_ms);
                return Err(BlockchainError::RateLimited {
                    message: "Bitcoin Core RPC returned HTTP 429 Too Many Requests".to_string(),
                    retry_after_ms,
                });
            }

            let resp_bytes = read_bounded_body(resp, max_bytes).await?;

            // Bitcoin Core uses HTTP 500 to deliver structured JSON-RPC errors (such as -5 NotFound).
            // Allow JSON-RPC error parsing on 500 before falling back to a generic transport error.
            if !status.is_success() && status != reqwest::StatusCode::INTERNAL_SERVER_ERROR {
                return Err(BlockchainError::Transport(format!(
                    "Bitcoin Core RPC returned HTTP {status}"
                )));
            }

            return Ok(resp_bytes);
        }
    }

    async fn rpc_call<T: DeserializeOwned>(
        &self,
        method: &str,
        params: Vec<Value>,
    ) -> Result<T, BlockchainError> {
        let req_payload = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": method,
            "params": params,
        });
        let body = serde_json::to_vec(&req_payload)
            .map_err(|e| BlockchainError::Decode(format!("failed to encode RPC request: {e}")))?;

        let raw = self.post_rpc_bytes(body, self.max_response_bytes).await?;
        let envelope: RpcResponseEnvelope<T> = serde_json::from_slice(&raw).map_err(|e| {
            BlockchainError::Decode(format!("malformed RPC JSON for {method}: {e}"))
        })?;

        if let Some(err) = envelope.error {
            return Err(map_rpc_error(method, &err));
        }
        envelope.result.ok_or_else(|| {
            BlockchainError::Decode(format!("RPC response for {method} missing 'result' field"))
        })
    }

    async fn rpc_batch_raw(
        &self,
        requests: &[(&str, Vec<Value>)],
    ) -> Result<Vec<Result<Box<RawValue>, RpcErrorObj>>, BlockchainError> {
        if requests.is_empty() {
            return Ok(Vec::new());
        }
        let batch_json: Vec<Value> = requests
            .iter()
            .enumerate()
            .map(|(idx, (method, params))| {
                json!({
                    "jsonrpc": "2.0",
                    "id": idx,
                    "method": method,
                    "params": params,
                })
            })
            .collect();
        let body = serde_json::to_vec(&batch_json).map_err(|e| {
            BlockchainError::Decode(format!("failed to encode RPC batch request: {e}"))
        })?;

        let raw = self
            .post_rpc_bytes(body, self.max_batch_response_bytes)
            .await?;
        let envelopes: Vec<RpcRawEnvelope> = serde_json::from_slice(&raw).map_err(|e| {
            BlockchainError::Decode(format!("malformed JSON-RPC batch response: {e}"))
        })?;

        let mut ordered: Vec<Option<Result<Box<RawValue>, RpcErrorObj>>> =
            (0..requests.len()).map(|_| None).collect();

        for env in envelopes {
            let Some(id) = env
                .id
                .and_then(|v| v.as_u64())
                .and_then(|n| usize::try_from(n).ok())
            else {
                continue;
            };
            if id >= ordered.len() {
                continue;
            }
            if let Some(err) = env.error {
                ordered[id] = Some(Err(err));
            } else if let Some(res) = env.result {
                ordered[id] = Some(Ok(res));
            }
        }

        let mut out = Vec::with_capacity(requests.len());
        for (idx, slot) in ordered.into_iter().enumerate() {
            match slot {
                Some(entry) => out.push(entry),
                None => out.push(Err(RpcErrorObj {
                    code: -32603,
                    message: format!("missing batch response entry for request id {idx}"),
                })),
            }
        }
        Ok(out)
    }

    async fn resolve_block_heights(
        &self,
        hashes: &[BlockHash],
    ) -> Result<HashMap<BlockHash, (u32, u64)>, BlockchainError> {
        let mut resolved = HashMap::new();
        let mut missing = Vec::new();
        let mut seen = BTreeSet::new();

        {
            let memo = self.header_memo.lock().await;
            for &h in hashes {
                if !seen.insert(h) {
                    continue;
                }
                if let Some(pair) = memo.get(&h) {
                    resolved.insert(h, pair);
                } else {
                    missing.push(h);
                }
            }
        }

        if missing.is_empty() {
            return Ok(resolved);
        }

        for chunk in missing.chunks(self.max_batch_size) {
            let reqs: Vec<(&str, Vec<Value>)> = chunk
                .iter()
                .map(|h| ("getblockheader", vec![json!(h.to_string()), json!(true)]))
                .collect();
            let batch_res = self.rpc_batch_raw(&reqs).await?;

            let mut memo = self.header_memo.lock().await;
            for (&hash, item) in chunk.iter().zip(batch_res) {
                let raw = item.map_err(|e| map_rpc_error("getblockheader", &e))?;
                let hdr: RpcBlockHeader = serde_json::from_str(raw.get()).map_err(|e| {
                    BlockchainError::Decode(format!("invalid getblockheader JSON: {e}"))
                })?;
                memo.insert(hash, hdr.height, hdr.time);
                resolved.insert(hash, (hdr.height, hdr.time));
            }
        }

        Ok(resolved)
    }

    /// Resolve missing input prevouts via batched parent `getrawtransaction(..., false)`
    /// with a `gettxout` fallback for unspent mempool prevouts on `txindex=0` nodes.
    async fn fill_missing_prevouts(
        &self,
        txs: &mut [ResolvedTransaction],
    ) -> Result<(), BlockchainError> {
        let mut parent_txids_set: BTreeSet<Txid> = BTreeSet::new();
        for rtx in txs.iter() {
            if rtx.is_coinbase() {
                continue;
            }
            for inp in &rtx.inputs {
                if inp.prevout.is_none() {
                    parent_txids_set.insert(inp.outpoint.txid);
                }
            }
        }

        if parent_txids_set.is_empty() {
            return Ok(());
        }

        let parent_txids: Vec<Txid> = parent_txids_set.into_iter().collect();
        let mut parent_txs: HashMap<Txid, Transaction> = HashMap::new();

        for chunk in parent_txids.chunks(self.max_batch_size) {
            let reqs: Vec<(&str, Vec<Value>)> = chunk
                .iter()
                .map(|txid| {
                    (
                        "getrawtransaction",
                        vec![json!(txid.to_string()), json!(false)],
                    )
                })
                .collect();
            let batch_res = self.rpc_batch_raw(&reqs).await?;
            for (&ptxid, item) in chunk.iter().zip(batch_res) {
                match item {
                    Ok(raw) => {
                        let hex_str: String = serde_json::from_str(raw.get()).map_err(|e| {
                            BlockchainError::Decode(format!(
                                "invalid raw parent tx hex for {ptxid}: {e}"
                            ))
                        })?;
                        let ptx: Transaction = deserialize_hex(&hex_str).map_err(|e| {
                            BlockchainError::Decode(format!(
                                "failed to decode parent tx {ptxid}: {e}"
                            ))
                        })?;
                        if ptx.compute_txid() != ptxid {
                            return Err(BlockchainError::Decode(format!(
                                "parent txid mismatch: requested {ptxid}, decoded {}",
                                ptx.compute_txid()
                            )));
                        }
                        parent_txs.insert(ptxid, ptx);
                    }
                    Err(err) if err.code == -5 => {
                        // Missing parent under `txindex=0`; leave for `gettxout` fallback below.
                    }
                    Err(err) => return Err(map_rpc_error("getrawtransaction", &err)),
                }
            }
        }

        let mut still_missing_outpoints: Vec<bitcoin::OutPoint> = Vec::new();
        let mut seen_missing = BTreeSet::new();

        for rtx in txs.iter_mut() {
            if rtx.is_coinbase() {
                continue;
            }
            for inp in &mut rtx.inputs {
                if inp.prevout.is_some() {
                    continue;
                }
                if let Some(ptx) = parent_txs.get(&inp.outpoint.txid) {
                    inp.parent_output_count = Some(ptx.output.len());
                    if let Some(txout) = ptx.output.get(inp.outpoint.vout as usize) {
                        inp.prevout = Some(txout.clone());
                    }
                } else if seen_missing.insert(inp.outpoint) {
                    still_missing_outpoints.push(inp.outpoint);
                }
            }
        }

        if still_missing_outpoints.is_empty() {
            return Ok(());
        }

        // `gettxout(..., false)` reads confirmed chainstate directly: passing `include_mempool = true`
        // would hide UTXOs that are currently being spent by this mempool transaction itself.
        let mut utxo_prevouts: HashMap<bitcoin::OutPoint, TxOut> = HashMap::new();
        for chunk in still_missing_outpoints.chunks(self.max_batch_size) {
            let reqs: Vec<(&str, Vec<Value>)> = chunk
                .iter()
                .map(|op| {
                    (
                        "gettxout",
                        vec![json!(op.txid.to_string()), json!(op.vout), json!(false)],
                    )
                })
                .collect();
            let batch_res = self.rpc_batch_raw(&reqs).await?;
            for (&op, item) in chunk.iter().zip(batch_res) {
                let raw = match item {
                    Ok(raw) => raw,
                    Err(err) if err.code == -5 => continue,
                    Err(err) => return Err(map_rpc_error("gettxout", &err)),
                };
                if raw.get().trim() == "null" {
                    continue;
                }
                let rpc_utxo: RpcTxOut = serde_json::from_str(raw.get()).map_err(|e| {
                    BlockchainError::Decode(format!("invalid gettxout JSON for {op}: {e}"))
                })?;
                utxo_prevouts.insert(op, rpc_utxo.into_txout()?);
            }
        }

        for rtx in txs.iter_mut() {
            for inp in &mut rtx.inputs {
                if inp.prevout.is_none()
                    && let Some(txout) = utxo_prevouts.get(&inp.outpoint)
                {
                    inp.prevout = Some(txout.clone());
                }
            }
        }

        Ok(())
    }

    fn build_resolved_tx(
        &self,
        expected_txid: Txid,
        rpc_tx: RpcRawTx,
        block_heights: &HashMap<BlockHash, (u32, u64)>,
    ) -> Result<ResolvedTransaction, BlockchainError> {
        let tx: Transaction = deserialize_hex(&rpc_tx.hex).map_err(|e| {
            BlockchainError::Decode(format!("failed to deserialize tx {expected_txid} hex: {e}"))
        })?;
        let actual_txid = tx.compute_txid();
        if actual_txid != expected_txid {
            return Err(BlockchainError::Decode(format!(
                "transaction hash mismatch: requested {expected_txid}, decoded {actual_txid}"
            )));
        }

        let mut prevouts: Vec<Option<TxOut>> = Vec::with_capacity(tx.input.len());
        for idx in 0..tx.input.len() {
            let p = rpc_tx
                .vin
                .get(idx)
                .and_then(|v| v.prevout.as_ref())
                .map(RpcPrevout::to_txout)
                .transpose()?;
            prevouts.push(p);
        }

        let status = if let Some(bh) = rpc_tx.blockhash {
            let (height, hdr_time) = if let Some(h) = rpc_tx.blockheight {
                (h, rpc_tx.blocktime.or(rpc_tx.time).unwrap_or(0))
            } else if let Some(&(h, t)) = block_heights.get(&bh) {
                (h, rpc_tx.blocktime.unwrap_or(t))
            } else {
                return Err(BlockchainError::Decode(format!(
                    "missing block height for confirmed tx {expected_txid} in block {bh}"
                )));
            };
            TxStatus::Confirmed {
                block_height: height,
                block_time: hdr_time,
                confirmations: rpc_tx.confirmations,
                block_hash: Some(bh),
            }
        } else {
            TxStatus::Mempool {
                first_seen: rpc_tx.time,
            }
        };

        Ok(ResolvedTransaction::from_tx_and_prevouts(
            tx,
            prevouts,
            status,
            self.network,
        ))
    }
}

#[async_trait]
impl BlockchainDataSource for BitcoinRpcClient {
    fn backend_name(&self) -> &'static str {
        "bitcoin-core-rpc"
    }

    fn network(&self) -> Network {
        self.network
    }

    fn privacy_tier(&self) -> PrivacyTier {
        self.privacy_tier
    }

    fn capabilities(&self) -> DataSourceCapabilities {
        DataSourceCapabilities {
            tx_lookup: true,
            inline_prevouts: self.supports_verbosity_2.load(Ordering::Relaxed),
            outspend_lookup: false,
            address_history: false,
            mempool_status: true,
            batch_tx_lookup: true,
            batch_outspend_lookup: false,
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
                "empty result from Bitcoin Core RPC lookup".to_string(),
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

        let mut final_out: Vec<(Txid, Result<ResolvedTransaction, BlockchainError>)> =
            Vec::with_capacity(txids.len());

        for chunk in txids.chunks(self.max_batch_size) {
            let mut try_verbosity_2 = self.supports_verbosity_2.load(Ordering::Relaxed);

            let raw_batch = loop {
                // Core v24+ accepts integer `2` (inline prevouts); older Core versions require
                // boolean `true` for verbose JSON (`1` is rejected with RPC -3 on Core < v24).
                let verbosity_param = if try_verbosity_2 {
                    json!(2)
                } else {
                    json!(true)
                };
                let reqs: Vec<(&str, Vec<Value>)> = chunk
                    .iter()
                    .map(|txid| {
                        (
                            "getrawtransaction",
                            vec![json!(txid.to_string()), verbosity_param.clone()],
                        )
                    })
                    .collect();
                match self.rpc_batch_raw(&reqs).await {
                    Ok(results) => {
                        let rejected_v2 = try_verbosity_2
                            && results
                                .iter()
                                .any(|r| matches!(r, Err(e) if is_verbosity_2_rejected(e)));
                        if rejected_v2 {
                            self.supports_verbosity_2.store(false, Ordering::Relaxed);
                            try_verbosity_2 = false;
                            continue;
                        }
                        break Ok(results);
                    }
                    Err(err) => break Err(err),
                }
            };

            let raw_batch = match raw_batch {
                Ok(b) => b,
                Err(err) => {
                    for &txid in chunk {
                        final_out.push((txid, Err(err.clone())));
                    }
                    continue;
                }
            };

            let mut parsed: Vec<(Txid, Result<RpcRawTx, BlockchainError>)> =
                Vec::with_capacity(chunk.len());
            let mut needed_headers: Vec<BlockHash> = Vec::new();

            for (&txid, item) in chunk.iter().zip(raw_batch) {
                match item {
                    Ok(raw) => match serde_json::from_str::<RpcRawTx>(raw.get()) {
                        Ok(rpc_tx) => {
                            if rpc_tx.blockheight.is_none()
                                && let Some(bh) = rpc_tx.blockhash
                            {
                                needed_headers.push(bh);
                            }
                            parsed.push((txid, Ok(rpc_tx)));
                        }
                        Err(e) => parsed.push((
                            txid,
                            Err(BlockchainError::Decode(format!(
                                "invalid getrawtransaction JSON for {txid}: {e}"
                            ))),
                        )),
                    },
                    Err(e) => parsed.push((txid, Err(map_rpc_error("getrawtransaction", &e)))),
                }
            }

            let block_heights = match self.resolve_block_heights(&needed_headers).await {
                Ok(map) => map,
                Err(err) => {
                    for (txid, res) in parsed {
                        match res {
                            Ok(_) => final_out.push((txid, Err(err.clone()))),
                            Err(e) => final_out.push((txid, Err(e))),
                        }
                    }
                    continue;
                }
            };

            let mut ok_indices: Vec<usize> = Vec::new();
            let mut ok_txs: Vec<ResolvedTransaction> = Vec::new();
            let mut chunk_slots: Vec<(Txid, Option<Result<ResolvedTransaction, BlockchainError>>)> =
                Vec::with_capacity(parsed.len());

            for (idx, (txid, item)) in parsed.into_iter().enumerate() {
                match item {
                    Ok(rpc_tx) => match self.build_resolved_tx(txid, rpc_tx, &block_heights) {
                        Ok(rtx) => {
                            ok_indices.push(idx);
                            ok_txs.push(rtx);
                            chunk_slots.push((txid, None));
                        }
                        Err(e) => chunk_slots.push((txid, Some(Err(e)))),
                    },
                    Err(e) => chunk_slots.push((txid, Some(Err(e)))),
                }
            }

            if let Err(err) = self.fill_missing_prevouts(&mut ok_txs).await {
                for &idx in &ok_indices {
                    chunk_slots[idx].1 = Some(Err(err.clone()));
                }
            } else {
                for (idx, rtx) in ok_indices.into_iter().zip(ok_txs) {
                    chunk_slots[idx].1 = Some(Ok(rtx));
                }
            }

            for (txid, slot) in chunk_slots {
                let res = slot.unwrap_or_else(|| {
                    Err(BlockchainError::Transport(
                        "missing resolved transaction slot".to_string(),
                    ))
                });
                final_out.push((txid, res));
            }
        }

        final_out
    }

    async fn get_tip_height(&self) -> Result<u32, BlockchainError> {
        self.rpc_call("getblockcount", Vec::new()).await
    }
}

fn is_verbosity_2_rejected(err: &RpcErrorObj) -> bool {
    if err.code == -3 {
        // RPC_TYPE_ERROR on Core < v24 ("JSON value of type number is not of expected type bool").
        return true;
    }
    if !matches!(err.code, -1 | -8 | -32602) {
        return false;
    }
    let lower = err.message.to_ascii_lowercase();
    lower.contains("verbosity")
        || lower.contains("bool")
        || lower.contains("invalid")
        || lower.contains("out of range")
        || lower.contains("getrawtransaction")
}

fn map_rpc_error(method: &str, err: &RpcErrorObj) -> BlockchainError {
    match err.code {
        -5 => BlockchainError::NotFound(format!("{method}: {}", err.message)),
        -28 => BlockchainError::Transport(format!("Bitcoin Core warming up: {}", err.message)),
        -8 | -22 => BlockchainError::Decode(format!("{method} RPC {}: {}", err.code, err.message)),
        _ => BlockchainError::Transport(format!("{method} RPC {}: {}", err.code, err.message)),
    }
}

#[derive(Debug, Deserialize)]
struct RpcErrorObj {
    code: i64,
    message: String,
}

#[derive(Debug, Deserialize)]
struct RpcResponseEnvelope<T> {
    result: Option<T>,
    error: Option<RpcErrorObj>,
}

/// Preserve explicit JSON `"result": null` as `Some(RawValue("null"))` rather than `None`,
/// so RPCs like `gettxout` returning `null` for spent UTXOs are distinguished from absent fields.
fn deserialize_raw_preserving_null<'de, D>(
    deserializer: D,
) -> Result<Option<Box<RawValue>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let raw = Box::<RawValue>::deserialize(deserializer)?;
    Ok(Some(raw))
}

#[derive(Debug, Deserialize)]
struct RpcRawEnvelope {
    id: Option<Value>,
    #[serde(default, deserialize_with = "deserialize_raw_preserving_null")]
    result: Option<Box<RawValue>>,
    error: Option<RpcErrorObj>,
}

#[derive(Debug, Deserialize)]
struct RpcBlockchainInfo {
    chain: String,
}

#[derive(Debug, Deserialize)]
struct RpcBlockHeader {
    height: u32,
    time: u64,
}

#[derive(Debug, Deserialize)]
struct RpcRawTx {
    hex: String,
    #[serde(default)]
    confirmations: Option<u32>,
    #[serde(default)]
    blockhash: Option<BlockHash>,
    #[serde(default)]
    blocktime: Option<u64>,
    #[serde(default)]
    time: Option<u64>,
    #[serde(default)]
    blockheight: Option<u32>,
    #[serde(default)]
    vin: Vec<RpcVin>,
}

#[derive(Debug, Deserialize)]
struct RpcVin {
    #[serde(default)]
    prevout: Option<RpcPrevout>,
}

#[derive(Debug, Deserialize)]
struct RpcPrevout {
    value: Box<RawValue>,
    #[serde(rename = "scriptPubKey")]
    script_pub_key: RpcScriptPubKey,
}

impl RpcPrevout {
    fn to_txout(&self) -> Result<TxOut, BlockchainError> {
        let sats = parse_btc_raw_to_sats(self.value.get())?;
        let script_bytes = decode_hex(&self.script_pub_key.hex)?;
        Ok(TxOut {
            value: Amount::from_sat(sats),
            script_pubkey: ScriptBuf::from_bytes(script_bytes),
        })
    }
}

#[derive(Debug, Deserialize)]
struct RpcTxOut {
    value: Box<RawValue>,
    #[serde(rename = "scriptPubKey")]
    script_pub_key: RpcScriptPubKey,
}

impl RpcTxOut {
    fn into_txout(self) -> Result<TxOut, BlockchainError> {
        let sats = parse_btc_raw_to_sats(self.value.get())?;
        let script_bytes = decode_hex(&self.script_pub_key.hex)?;
        Ok(TxOut {
            value: Amount::from_sat(sats),
            script_pubkey: ScriptBuf::from_bytes(script_bytes),
        })
    }
}

#[derive(Debug, Deserialize)]
struct RpcScriptPubKey {
    hex: String,
}
