//! Esplora REST client (compatible with Blockstream Esplora, local `electrs` REST,
//! and `mempool.space` APIs) implementing [`BlockchainDataSource`].

use std::collections::BTreeSet;
use std::fmt;
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use bitcoin::absolute::LockTime;
use bitcoin::consensus::encode::deserialize_hex;
use bitcoin::transaction::Version;
use bitcoin::{
    Amount, BlockHash, Network, OutPoint, Script, ScriptBuf, Sequence, Transaction, TxIn, TxOut,
    Txid, Witness,
};
use pathfinder_core::{
    BlockchainDataSource, BlockchainError, DataSourceCapabilities, OutspendStatus, PrivacyTier,
    ResolvedTransaction, ScriptHistoryPage, TxStatus,
};
use serde::Deserialize;
use tokio::sync::Semaphore;
use url::Url;

use crate::ratelimit::{RateLimitConfig, TokenBucket, parse_retry_after_ms};
use crate::transport::{
    DEFAULT_CONNECT_TIMEOUT, DEFAULT_MAX_CONCURRENCY, DEFAULT_MAX_RESPONSE_BYTES,
    DEFAULT_REQUEST_TIMEOUT, Socks5Config, TlsVerify, build_http_client,
    classify_host_privacy_tier, decode_hex, esplora_scripthash, read_bounded_body, redact_url,
    sanitize_reqwest_error,
};

/// Default maximum Esplora pagination pages fetched in one [`BlockchainDataSource::get_script_history`] call.
pub const DEFAULT_ESPLORA_MAX_HISTORY_PAGES: usize = 20;

/// Configuration for [`EsploraClient`].
#[derive(Clone)]
pub struct EsploraConfig {
    /// Base Esplora API URL (for example, `"http://127.0.0.1:3000"` or `"https://mempool.space/api"`).
    pub base_url: String,
    /// Expected Bitcoin network.
    pub network: Network,
    /// Optional explicit [`PrivacyTier`] override.
    ///
    /// When `None`, loopback/LAN hosts classify as [`PrivacyTier::SovereignLocal`], while
    /// public hosts and `.onion` Esplora URLs conservatively default to
    /// [`PrivacyTier::PublicThirdParty`] (override with [`Self::with_privacy_tier`] for a
    /// self-hosted hidden Esplora instance).
    pub privacy_tier: Option<PrivacyTier>,
    /// TCP/TLS connection timeout.
    pub connect_timeout: Duration,
    /// Per-request HTTP timeout.
    pub request_timeout: Duration,
    /// Maximum HTTP response body size (bytes).
    pub max_response_bytes: usize,
    /// Maximum concurrent HTTP requests for batched lookups.
    pub max_concurrency: usize,
    /// Maximum paginated `/scripthash/{h}/txs/chain/...` pages fetched per `get_script_history` call.
    pub max_history_pages: usize,
    /// Optional explicit token-bucket rate limit.
    ///
    /// When `None`, disabled for [`PrivacyTier::SovereignLocal`] and enabled with
    /// [`RateLimitConfig::public_esplora_default`] for remote/public endpoints.
    pub rate_limit: Option<RateLimitConfig>,
    /// Explicitly disable default rate limiting even on non-local endpoints.
    pub disable_default_rate_limit: bool,
    /// Optional SOCKS5 proxy (required for `.onion` Esplora endpoints).
    pub socks5_proxy: Option<Socks5Config>,
    /// TLS verification policy for `https://` endpoints.
    pub tls_verify: TlsVerify,
}

impl EsploraConfig {
    /// Construct an [`EsploraConfig`] with conservative defaults.
    #[must_use]
    pub fn new(base_url: impl Into<String>, network: Network) -> Self {
        Self {
            base_url: base_url.into(),
            network,
            privacy_tier: None,
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            request_timeout: DEFAULT_REQUEST_TIMEOUT,
            max_response_bytes: DEFAULT_MAX_RESPONSE_BYTES,
            max_concurrency: DEFAULT_MAX_CONCURRENCY,
            max_history_pages: DEFAULT_ESPLORA_MAX_HISTORY_PAGES,
            rate_limit: None,
            disable_default_rate_limit: false,
            socks5_proxy: None,
            tls_verify: TlsVerify::SystemWebPki,
        }
    }

    /// Explicitly override the endpoint [`PrivacyTier`].
    #[must_use]
    pub const fn with_privacy_tier(mut self, tier: PrivacyTier) -> Self {
        self.privacy_tier = Some(tier);
        self
    }

    /// Configure a custom token-bucket rate limit.
    #[must_use]
    pub const fn with_rate_limit(mut self, limit: RateLimitConfig) -> Self {
        self.rate_limit = Some(limit);
        self
    }

    /// Disable automatic client-side rate limiting.
    #[must_use]
    pub const fn without_rate_limit(mut self) -> Self {
        self.rate_limit = None;
        self.disable_default_rate_limit = true;
        self
    }

    /// Configure a SOCKS5 proxy (for Tor `.onion` or proxied Esplora endpoints).
    #[must_use]
    pub fn with_socks5_proxy(mut self, proxy: Socks5Config) -> Self {
        self.socks5_proxy = Some(proxy);
        self
    }

    /// Configure the TLS verification policy.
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

    /// Override bounded concurrency for batch operations.
    #[must_use]
    pub const fn with_max_concurrency(mut self, max_concurrency: usize) -> Self {
        self.max_concurrency = max_concurrency;
        self
    }
}

impl fmt::Debug for EsploraConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EsploraConfig")
            .field("base_url", &redact_url(&self.base_url))
            .field("network", &self.network)
            .field("privacy_tier", &self.privacy_tier)
            .field("connect_timeout", &self.connect_timeout)
            .field("request_timeout", &self.request_timeout)
            .field("max_concurrency", &self.max_concurrency)
            .field("rate_limit", &self.rate_limit)
            .field("socks5_proxy", &self.socks5_proxy)
            .field("tls_verify", &self.tls_verify)
            .finish()
    }
}

/// Esplora HTTP REST client implementing [`BlockchainDataSource`].
pub struct EsploraClient {
    base_url: String,
    network: Network,
    privacy_tier: PrivacyTier,
    http: reqwest::Client,
    max_response_bytes: usize,
    max_history_pages: usize,
    max_concurrency: usize,
    concurrency: Arc<Semaphore>,
    rate_limiter: Option<TokenBucket>,
}

impl fmt::Debug for EsploraClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EsploraClient")
            .field("base_url", &redact_url(&self.base_url))
            .field("network", &self.network)
            .field("privacy_tier", &self.privacy_tier)
            .field("max_response_bytes", &self.max_response_bytes)
            .field("has_rate_limiter", &self.rate_limiter.is_some())
            .finish()
    }
}

impl EsploraClient {
    /// Construct a new [`EsploraClient`] from [`EsploraConfig`].
    pub fn new(config: EsploraConfig) -> Result<Self, BlockchainError> {
        let trimmed = config.base_url.trim_end_matches('/').to_string();
        let parsed = Url::parse(&trimmed).map_err(|e| {
            BlockchainError::Transport(format!(
                "invalid Esplora URL '{}': {e}",
                redact_url(&trimmed)
            ))
        })?;
        if !matches!(parsed.scheme(), "http" | "https") {
            return Err(BlockchainError::Transport(format!(
                "unsupported Esplora URL scheme '{}'; expected http or https",
                parsed.scheme()
            )));
        }

        let host = parsed.host_str().unwrap_or("");
        // Conservative default: `.onion` Esplora endpoints may be public third-party mirrors
        // (such as mempool.space's onion), so require an explicit override for SelfHostedTor.
        let privacy_tier = config
            .privacy_tier
            .unwrap_or_else(|| classify_host_privacy_tier(host, PrivacyTier::PublicThirdParty));

        let http = build_http_client(
            &parsed,
            config.connect_timeout,
            config.request_timeout,
            config.socks5_proxy.as_ref(),
            &config.tls_verify,
        )?;

        let rate_limiter = if let Some(rl) = config.rate_limit {
            Some(TokenBucket::new(rl))
        } else if !config.disable_default_rate_limit && privacy_tier != PrivacyTier::SovereignLocal
        {
            Some(TokenBucket::new(RateLimitConfig::public_esplora_default()))
        } else {
            None
        };

        let max_concurrency = config.max_concurrency.max(1);
        Ok(Self {
            base_url: trimmed,
            network: config.network,
            privacy_tier,
            http,
            max_response_bytes: config.max_response_bytes.max(1024),
            max_history_pages: config.max_history_pages.max(1),
            max_concurrency,
            concurrency: Arc::new(Semaphore::new(max_concurrency)),
            rate_limiter,
        })
    }

    async fn get_bytes(&self, path: &str) -> Result<Vec<u8>, BlockchainError> {
        let _permit = self
            .concurrency
            .acquire()
            .await
            .map_err(|_| BlockchainError::Cancelled)?;
        if let Some(ref bucket) = self.rate_limiter {
            bucket.acquire().await;
        }

        let url = format!("{}{path}", self.base_url);
        let resp = self
            .http
            .get(&url)
            .send()
            .await
            .map_err(|e| BlockchainError::Transport(sanitize_reqwest_error(&e)))?;

        let status = resp.status();
        if status == reqwest::StatusCode::NOT_FOUND {
            return Err(BlockchainError::NotFound(format!(
                "Esplora resource not found: {path}"
            )));
        }
        if status == reqwest::StatusCode::UNAUTHORIZED || status == reqwest::StatusCode::FORBIDDEN {
            return Err(BlockchainError::AuthFailed(format!(
                "Esplora returned HTTP {status} for {path}"
            )));
        }
        if status == reqwest::StatusCode::TOO_MANY_REQUESTS {
            let retry_after_ms = resp
                .headers()
                .get(reqwest::header::RETRY_AFTER)
                .and_then(|v| v.to_str().ok())
                .and_then(parse_retry_after_ms);
            return Err(BlockchainError::RateLimited {
                message: format!("Esplora rate-limited request to {path}"),
                retry_after_ms,
            });
        }
        if !status.is_success() {
            return Err(BlockchainError::Transport(format!(
                "Esplora returned HTTP {status} for {path}"
            )));
        }

        read_bounded_body(resp, self.max_response_bytes).await
    }

    async fn fetch_tx_hex(&self, txid: &Txid) -> Result<Transaction, BlockchainError> {
        let raw = self.get_bytes(&format!("/tx/{txid}/hex")).await?;
        let hex_str = std::str::from_utf8(&raw)
            .map_err(|e| BlockchainError::Decode(format!("non-UTF8 /tx/{txid}/hex: {e}")))?
            .trim();
        let tx: Transaction = deserialize_hex(hex_str).map_err(|e| {
            BlockchainError::Decode(format!("failed to decode /tx/{txid}/hex: {e}"))
        })?;
        if tx.compute_txid() != *txid {
            return Err(BlockchainError::Decode(format!(
                "Esplora /tx/{txid}/hex txid mismatch: decoded {}",
                tx.compute_txid()
            )));
        }
        Ok(tx)
    }

    fn reconstruct_tx(dto: &EsploraTx) -> Result<Transaction, BlockchainError> {
        let mut inputs = Vec::with_capacity(dto.vin.len());
        for vin in &dto.vin {
            let previous_output = if vin.is_coinbase {
                OutPoint::null()
            } else {
                let prev_txid_str = vin.txid.as_deref().ok_or_else(|| {
                    BlockchainError::Decode("non-coinbase Esplora vin missing txid".to_string())
                })?;
                let prev_txid = Txid::from_str(prev_txid_str).map_err(|e| {
                    BlockchainError::Decode(format!("invalid vin txid '{prev_txid_str}': {e}"))
                })?;
                let vout = vin.vout.ok_or_else(|| {
                    BlockchainError::Decode("non-coinbase Esplora vin missing vout".to_string())
                })?;
                OutPoint {
                    txid: prev_txid,
                    vout,
                }
            };

            let script_sig = match vin.scriptsig.as_deref() {
                Some(h) if !h.is_empty() => ScriptBuf::from_bytes(decode_hex(h)?),
                _ => ScriptBuf::new(),
            };

            let mut witness = Witness::new();
            if let Some(ref wit_items) = vin.witness {
                for item_hex in wit_items {
                    witness.push(decode_hex(item_hex)?);
                }
            }

            inputs.push(TxIn {
                previous_output,
                script_sig,
                sequence: Sequence(vin.sequence),
                witness,
            });
        }

        let mut outputs = Vec::with_capacity(dto.vout.len());
        for vout in &dto.vout {
            let spk = ScriptBuf::from_bytes(decode_hex(&vout.scriptpubkey)?);
            outputs.push(TxOut {
                value: Amount::from_sat(vout.value),
                script_pubkey: spk,
            });
        }

        Ok(Transaction {
            version: Version(dto.version),
            lock_time: LockTime::from_consensus(dto.locktime),
            input: inputs,
            output: outputs,
        })
    }
}

#[async_trait]
impl BlockchainDataSource for EsploraClient {
    fn backend_name(&self) -> &'static str {
        "esplora"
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
            inline_prevouts: true,
            outspend_lookup: true,
            address_history: true,
            mempool_status: true,
            batch_tx_lookup: false,
            batch_outspend_lookup: true,
        }
    }

    async fn get_resolved_transaction(
        &self,
        txid: &Txid,
    ) -> Result<ResolvedTransaction, BlockchainError> {
        let raw = self.get_bytes(&format!("/tx/{txid}")).await?;
        let dto: EsploraTx = serde_json::from_slice(&raw).map_err(|e| {
            BlockchainError::Decode(format!("invalid Esplora /tx/{txid} JSON: {e}"))
        })?;

        let dto_txid = Txid::from_str(&dto.txid).map_err(|e| {
            BlockchainError::Decode(format!("invalid Esplora /tx/{txid} txid field: {e}"))
        })?;
        if dto_txid != *txid {
            return Err(BlockchainError::Decode(format!(
                "Esplora /tx/{txid} returned mismatched txid {dto_txid}"
            )));
        }

        // `compute_txid()` does not commit to SegWit witness data, so also verify
        // reconstructed weight/size (when provided) and SegWit witness presence before
        // accepting the JSON reconstruction without falling back to `/tx/{txid}/hex`.
        let tx = match Self::reconstruct_tx(&dto) {
            Ok(rebuilt)
                if rebuilt.compute_txid() == *txid
                    && dto.weight.is_none_or(|w| rebuilt.weight().to_wu() == w)
                    && dto.size.is_none_or(|s| rebuilt.total_size() == s)
                    && !has_missing_segwit_witness(&dto) =>
            {
                rebuilt
            }
            _ => self.fetch_tx_hex(txid).await?,
        };

        let mut prevouts = Vec::with_capacity(tx.input.len());
        for (idx, txin) in tx.input.iter().enumerate() {
            let p = dto
                .vin
                .get(idx)
                .filter(|v| vin_matches_input(v, txin))
                .and_then(|v| v.prevout.as_ref())
                .map(|po| {
                    Ok::<TxOut, BlockchainError>(TxOut {
                        value: Amount::from_sat(po.value),
                        script_pubkey: ScriptBuf::from_bytes(decode_hex(&po.scriptpubkey)?),
                    })
                })
                .transpose()?;
            prevouts.push(p);
        }

        let status = if dto.status.confirmed {
            let block_height = dto.status.block_height.ok_or_else(|| {
                BlockchainError::Decode(format!(
                    "confirmed Esplora tx {txid} missing status.block_height"
                ))
            })?;
            let block_time = dto.status.block_time.unwrap_or(0);
            let block_hash = dto
                .status
                .block_hash
                .as_deref()
                .map(BlockHash::from_str)
                .transpose()
                .map_err(|e| BlockchainError::Decode(format!("invalid Esplora block_hash: {e}")))?;
            TxStatus::Confirmed {
                block_height,
                block_time,
                confirmations: None,
                block_hash,
            }
        } else {
            TxStatus::Mempool { first_seen: None }
        };

        Ok(ResolvedTransaction::from_tx_and_prevouts(
            tx,
            prevouts,
            status,
            self.network,
        ))
    }

    async fn get_resolved_transactions_batch(
        &self,
        txids: &[Txid],
    ) -> Vec<(Txid, Result<ResolvedTransaction, BlockchainError>)> {
        run_bounded_ordered(txids, self.max_concurrency, |txid| async move {
            (txid, self.get_resolved_transaction(&txid).await)
        })
        .await
    }

    async fn get_outspend(&self, outpoint: &OutPoint) -> Result<OutspendStatus, BlockchainError> {
        let raw = self
            .get_bytes(&format!("/tx/{}/outspend/{}", outpoint.txid, outpoint.vout))
            .await?;
        let dto: EsploraOutspend = serde_json::from_slice(&raw)
            .map_err(|e| BlockchainError::Decode(format!("invalid Esplora outspend JSON: {e}")))?;
        dto.into_status()
    }

    async fn get_tx_outspends(
        &self,
        txid: &Txid,
        _output_scripts: Option<&[ScriptBuf]>,
    ) -> Result<Vec<OutspendStatus>, BlockchainError> {
        let raw = self.get_bytes(&format!("/tx/{txid}/outspends")).await?;
        let dtos: Vec<EsploraOutspend> = serde_json::from_slice(&raw).map_err(|e| {
            BlockchainError::Decode(format!("invalid Esplora /tx/{txid}/outspends JSON: {e}"))
        })?;
        dtos.into_iter().map(EsploraOutspend::into_status).collect()
    }

    async fn get_outspends_batch(
        &self,
        outpoints: &[OutPoint],
    ) -> Vec<(OutPoint, Result<OutspendStatus, BlockchainError>)> {
        run_bounded_ordered(outpoints, self.max_concurrency, |op| async move {
            (op, self.get_outspend(&op).await)
        })
        .await
    }

    async fn get_script_history(
        &self,
        script_pubkey: &Script,
        limit: usize,
        cursor: Option<&str>,
    ) -> Result<ScriptHistoryPage, BlockchainError> {
        if limit == 0 {
            return Ok(ScriptHistoryPage {
                txids: Vec::new(),
                next_cursor: cursor.map(str::to_string),
                truncated: false,
            });
        }

        let scripthash = esplora_scripthash(script_pubkey);
        let mut txids: Vec<Txid> = Vec::new();
        let mut seen: BTreeSet<Txid> = BTreeSet::new();
        let mut current_cursor: Option<String> = match cursor {
            Some(c) => {
                // Validate cursor is a well-formed txid before embedding it in the URL path.
                let parsed = Txid::from_str(c.trim()).map_err(|e| {
                    BlockchainError::Decode(format!("invalid Esplora history cursor '{c}': {e}"))
                })?;
                Some(parsed.to_string())
            }
            None => None,
        };
        let mut truncated = false;
        let mut last_returned_confirmed: Option<Txid> = None;
        let mut seen_cursors: BTreeSet<String> = BTreeSet::new();

        for _ in 0..self.max_history_pages {
            let path = match &current_cursor {
                None => format!("/scripthash/{scripthash}/txs"),
                Some(last_seen) => {
                    if !seen_cursors.insert(last_seen.clone()) {
                        // Guard against broken servers repeating an identical pagination cursor.
                        current_cursor = None;
                        break;
                    }
                    format!("/scripthash/{scripthash}/txs/chain/{last_seen}")
                }
            };
            let raw = self.get_bytes(&path).await?;
            let page: Vec<EsploraHistoryTx> = serde_json::from_slice(&raw).map_err(|e| {
                BlockchainError::Decode(format!("invalid Esplora scripthash history JSON: {e}"))
            })?;

            if page.is_empty() {
                current_cursor = None;
                break;
            }

            let mut page_confirmed_count = 0usize;
            let mut page_new_confirmed = 0usize;
            let mut page_last_confirmed: Option<Txid> = None;

            for item in &page {
                let txid = Txid::from_str(&item.txid).map_err(|e| {
                    BlockchainError::Decode(format!("invalid txid in Esplora history: {e}"))
                })?;
                if item.status.confirmed {
                    page_confirmed_count += 1;
                    page_last_confirmed = Some(txid);
                }
                if !seen.insert(txid) {
                    continue;
                }
                if item.status.confirmed {
                    page_new_confirmed += 1;
                }
                if txids.len() < limit {
                    txids.push(txid);
                    if item.status.confirmed {
                        last_returned_confirmed = Some(txid);
                    }
                } else {
                    truncated = true;
                }
            }

            if txids.len() >= limit {
                if truncated || (page_confirmed_count >= 25 && page_new_confirmed > 0) {
                    truncated = true;
                    current_cursor = last_returned_confirmed.map(|t| t.to_string());
                } else {
                    current_cursor = None;
                }
                break;
            }

            // Esplora returns up to 25 confirmed transactions per chain page.
            if page_confirmed_count < 25 || page_new_confirmed == 0 {
                current_cursor = None;
                break;
            }

            match page_last_confirmed {
                Some(last) => current_cursor = Some(last.to_string()),
                None => {
                    current_cursor = None;
                    break;
                }
            }
        }

        if txids.len() < limit && current_cursor.is_some() {
            // Reached `max_history_pages` with more confirmed pages remaining.
            truncated = true;
        }

        Ok(ScriptHistoryPage {
            txids,
            next_cursor: if truncated { current_cursor } else { None },
            truncated,
        })
    }

    async fn get_tip_height(&self) -> Result<u32, BlockchainError> {
        let raw = self.get_bytes("/blocks/tip/height").await?;
        let text = std::str::from_utf8(&raw)
            .map_err(|e| BlockchainError::Decode(format!("non-UTF8 tip height response: {e}")))?
            .trim();
        text.parse::<u32>()
            .map_err(|e| BlockchainError::Decode(format!("invalid tip height '{text}': {e}")))
    }
}

/// Execute `make_fut` across `items` with at most `max_in_flight` active futures at once
/// while preserving exact input order (avoids O(N^2) polling and upfront N-future allocation).
async fn run_bounded_ordered<I, F, Fut, T>(items: &[I], max_in_flight: usize, make_fut: F) -> Vec<T>
where
    I: Copy,
    F: Fn(I) -> Fut,
    Fut: std::future::Future<Output = T>,
{
    use std::pin::Pin;
    use std::task::{Context, Poll};

    struct BoundedRunner<'a, I, F, Fut, T> {
        items: &'a [I],
        make_fut: F,
        max_in_flight: usize,
        next_to_start: usize,
        active: Vec<(usize, Pin<Box<Fut>>)>,
        results: Vec<Option<T>>,
    }

    impl<I, F, Fut, T> Unpin for BoundedRunner<'_, I, F, Fut, T> {}

    impl<I, F, Fut, T> std::future::Future for BoundedRunner<'_, I, F, Fut, T>
    where
        I: Copy,
        F: Fn(I) -> Fut,
        Fut: std::future::Future<Output = T>,
    {
        type Output = Vec<T>;

        fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
            let this = self.get_mut();
            loop {
                while this.active.len() < this.max_in_flight
                    && this.next_to_start < this.items.len()
                {
                    let idx = this.next_to_start;
                    this.next_to_start += 1;
                    let fut = (this.make_fut)(this.items[idx]);
                    this.active.push((idx, Box::pin(fut)));
                }

                let mut made_progress = false;
                let mut i = 0;
                while i < this.active.len() {
                    if let Poll::Ready(val) = this.active[i].1.as_mut().poll(cx) {
                        let (idx, _) = this.active.swap_remove(i);
                        this.results[idx] = Some(val);
                        made_progress = true;
                    } else {
                        i += 1;
                    }
                }

                if this.active.is_empty() && this.next_to_start >= this.items.len() {
                    let out = this.results.iter_mut().filter_map(Option::take).collect();
                    return Poll::Ready(out);
                }

                if !made_progress {
                    return Poll::Pending;
                }
            }
        }
    }

    let limit = max_in_flight.max(1);
    BoundedRunner {
        items,
        make_fut,
        max_in_flight: limit,
        next_to_start: 0,
        active: Vec::with_capacity(limit.min(items.len())),
        results: (0..items.len()).map(|_| None).collect(),
    }
    .await
}

fn has_missing_segwit_witness(dto: &EsploraTx) -> bool {
    dto.vin.iter().any(|vin| {
        if vin.is_coinbase || vin.witness.is_some() {
            return false;
        }
        let Some(ref po) = vin.prevout else {
            return false;
        };
        let Ok(bytes) = decode_hex(&po.scriptpubkey) else {
            return false;
        };
        let spk = ScriptBuf::from_bytes(bytes);
        spk.is_p2wpkh() || spk.is_p2wsh() || spk.is_p2tr()
    })
}

fn vin_matches_input(vin: &EsploraVin, txin: &TxIn) -> bool {
    if vin.is_coinbase {
        return txin.previous_output.is_null();
    }
    let Some(ref txid_str) = vin.txid else {
        return false;
    };
    let Ok(txid) = Txid::from_str(txid_str) else {
        return false;
    };
    vin.vout
        .is_some_and(|vout| txin.previous_output == OutPoint { txid, vout })
}

#[derive(Debug, Deserialize)]
struct EsploraTx {
    txid: String,
    version: i32,
    locktime: u32,
    #[serde(default)]
    size: Option<usize>,
    #[serde(default)]
    weight: Option<u64>,
    vin: Vec<EsploraVin>,
    vout: Vec<EsploraVout>,
    status: EsploraStatus,
}

#[derive(Debug, Deserialize)]
struct EsploraVin {
    #[serde(default)]
    txid: Option<String>,
    #[serde(default)]
    vout: Option<u32>,
    #[serde(default)]
    prevout: Option<EsploraVout>,
    #[serde(default)]
    scriptsig: Option<String>,
    #[serde(default)]
    witness: Option<Vec<String>>,
    #[serde(default)]
    is_coinbase: bool,
    sequence: u32,
}

#[derive(Debug, Deserialize)]
struct EsploraVout {
    scriptpubkey: String,
    value: u64,
}

#[derive(Debug, Deserialize)]
struct EsploraStatus {
    confirmed: bool,
    #[serde(default)]
    block_height: Option<u32>,
    #[serde(default)]
    block_hash: Option<String>,
    #[serde(default)]
    block_time: Option<u64>,
}

#[derive(Debug, Deserialize)]
struct EsploraOutspend {
    spent: bool,
    #[serde(default)]
    txid: Option<String>,
    #[serde(default)]
    vin: Option<u32>,
    #[serde(default)]
    status: Option<EsploraOutspendStatus>,
}

#[derive(Debug, Deserialize)]
struct EsploraOutspendStatus {
    #[serde(default)]
    confirmed: bool,
    #[serde(default)]
    block_height: Option<u32>,
}

impl EsploraOutspend {
    fn into_status(self) -> Result<OutspendStatus, BlockchainError> {
        if !self.spent {
            return Ok(OutspendStatus::Unspent);
        }
        let txid_str = self.txid.ok_or_else(|| {
            BlockchainError::Decode("spent Esplora outspend missing 'txid'".to_string())
        })?;
        let txid = Txid::from_str(&txid_str).map_err(|e| {
            BlockchainError::Decode(format!("invalid outspend txid '{txid_str}': {e}"))
        })?;
        let vin = self.vin.ok_or_else(|| {
            BlockchainError::Decode("spent Esplora outspend missing 'vin'".to_string())
        })?;
        let block_height = self
            .status
            .filter(|s| s.confirmed)
            .and_then(|s| s.block_height);
        Ok(OutspendStatus::Spent {
            txid,
            vin,
            block_height,
        })
    }
}

#[derive(Debug, Deserialize)]
struct EsploraHistoryTx {
    txid: String,
    status: EsploraStatus,
}
