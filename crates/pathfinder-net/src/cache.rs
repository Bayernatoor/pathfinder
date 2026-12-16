//! Reorg-safe, byte-bounded two-tier LRU + singleflight [`CachingDataSource`] decorator.
//!
//! Wraps any [`BlockchainDataSource`] without mutating backend semantics:
//! - **Immutable tier:** deeply confirmed transactions (`>= finality_confirmations`) and
//!   deeply confirmed [`OutspendStatus::Spent`] entries never expire by TTL and are evicted
//!   only under the `max_bytes` LRU budget.
//! - **Volatile tier:** mempool/shallow transactions, shallow `Spent`, optional `Unspent`
//!   (disabled by default with `unspent_ttl = 0s`), script history pages, and tip height
//!   use short TTLs and are automatically flushed on chain reorg detection.
//! - **Singleflight:** concurrent identical transaction or outspend fetches share one
//!   upstream call with cancellation-safe leader drop guards.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt;
use std::hash::Hash;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use bitcoin::hashes::{Hash as BitcoinHash, sha256};
use bitcoin::{BlockHash, Network, OutPoint, Script, ScriptBuf, Txid};
use pathfinder_core::{
    BlockchainDataSource, BlockchainError, DataSourceCapabilities, OutspendStatus, PrivacyTier,
    ResolvedTransaction, ScriptHistoryPage, TxStatus,
};
use tokio::sync::{Mutex, watch};

/// Default total memory budget for [`CachingDataSource`] (48 MiB, sized for Start9 / Raspberry Pi).
pub const DEFAULT_CACHE_MAX_BYTES: usize = 48 * 1024 * 1024;

/// Maximum shallow `(height -> block_hash)` records kept for reorg detection.
const MAX_OBSERVED_BLOCK_HASHES: usize = 128;

/// Monotonic millisecond clock abstraction enabling deterministic TTL testing without `sleep`.
pub trait Clock: Send + Sync {
    /// Current monotonic timestamp in milliseconds.
    fn now_ms(&self) -> u64;
}

/// Default production [`Clock`] backed by a monotonic [`Instant`].
#[derive(Debug)]
pub struct SystemClock {
    origin: Instant,
}

impl Default for SystemClock {
    fn default() -> Self {
        Self::new()
    }
}

impl SystemClock {
    /// Construct a new monotonic [`SystemClock`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            origin: Instant::now(),
        }
    }
}

impl Clock for SystemClock {
    fn now_ms(&self) -> u64 {
        u64::try_from(self.origin.elapsed().as_millis()).unwrap_or(u64::MAX)
    }
}

/// Configuration for [`CachingDataSource`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CacheConfig {
    /// Approximate memory ceiling across all cached entries (bytes).
    pub max_bytes: usize,
    /// Minimum confirmation depth required to promote a transaction or spent outpoint
    /// into the TTL-free immutable tier.
    pub finality_confirmations: u32,
    /// TTL for mempool and shallowly confirmed (`< finality_confirmations`) transactions.
    pub volatile_tx_ttl: Duration,
    /// TTL for [`OutspendStatus::Unspent`] entries (`Duration::ZERO` disables caching unspent
    /// outputs so live spends are never missed).
    pub unspent_ttl: Duration,
    /// TTL for mempool or shallowly confirmed [`OutspendStatus::Spent`] entries.
    pub volatile_outspend_ttl: Duration,
    /// TTL for cached [`ScriptHistoryPage`] responses.
    pub script_history_ttl: Duration,
    /// TTL for cached [`BlockchainDataSource::get_tip_height`] responses.
    pub tip_height_ttl: Duration,
    /// Coalesce concurrent identical lookups onto one upstream call.
    pub singleflight: bool,
}

impl Default for CacheConfig {
    fn default() -> Self {
        Self {
            max_bytes: DEFAULT_CACHE_MAX_BYTES,
            finality_confirmations: 6,
            volatile_tx_ttl: Duration::from_secs(30),
            unspent_ttl: Duration::ZERO,
            volatile_outspend_ttl: Duration::from_secs(30),
            script_history_ttl: Duration::from_secs(30),
            tip_height_ttl: Duration::from_secs(10),
            singleflight: true,
        }
    }
}

/// Snapshot of [`CachingDataSource`] runtime counters and memory usage.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CacheStats {
    /// Number of cache hits served without calling the inner backend.
    pub hits: u64,
    /// Number of cache misses forwarded to the inner backend.
    pub misses: u64,
    /// Number of concurrent callers coalesced onto an in-flight leader request.
    pub coalesced: u64,
    /// Number of entries evicted due to the `max_bytes` LRU budget.
    pub evictions: u64,
    /// Number of times a chain reorg or tip regression flushed the volatile tier.
    pub reorg_invalidations: u64,
    /// Current estimated memory footprint across cached entries (bytes).
    pub estimated_bytes: usize,
    /// Current number of cached entries.
    pub entries: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum CacheKey {
    Tx(Txid),
    Outspend(OutPoint),
    ScriptHistory {
        script_sha256: [u8; 32],
        limit: usize,
        cursor: Option<String>,
    },
}

#[derive(Debug, Clone)]
enum CacheValue {
    Tx(ResolvedTransaction),
    Outspend(OutspendStatus),
    ScriptHistory(ScriptHistoryPage),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CacheTier {
    Immutable,
    Volatile,
}

struct CacheEntry {
    value: CacheValue,
    bytes: usize,
    expires_at_ms: Option<u64>,
    seq: u64,
}

#[derive(Default)]
struct CacheState {
    entries: HashMap<CacheKey, CacheEntry>,
    lru_order: BTreeMap<u64, CacheKey>,
    volatile_keys: HashSet<CacheKey>,
    next_seq: u64,
    total_bytes: usize,
    tip_height: Option<(u32, u64)>,
    highest_tip: Option<u32>,
    observed_block_hashes: BTreeMap<u32, BlockHash>,
    evictions: u64,
    reorg_invalidations: u64,
}

impl CacheState {
    fn touch_and_get(&mut self, key: &CacheKey, now_ms: u64) -> Option<CacheValue> {
        let expired = self
            .entries
            .get(key)
            .and_then(|e| e.expires_at_ms)
            .is_some_and(|exp| now_ms >= exp);
        if expired {
            self.remove_key(key);
            return None;
        }

        let new_seq = self.bump_seq();
        let entry = self.entries.get_mut(key)?;
        let old_seq = entry.seq;
        entry.seq = new_seq;
        let cloned = entry.value.clone();
        self.lru_order.remove(&old_seq);
        self.lru_order.insert(new_seq, key.clone());
        Some(cloned)
    }

    fn insert(
        &mut self,
        key: CacheKey,
        value: CacheValue,
        bytes: usize,
        tier: CacheTier,
        expires_at_ms: Option<u64>,
        max_bytes: usize,
    ) {
        // Avoid wiping the cache for one pathologically large transaction or history page.
        if max_bytes == 0 || bytes > (max_bytes / 4).max(1) {
            return;
        }

        self.remove_key(&key);

        while self.total_bytes.saturating_add(bytes) > max_bytes {
            let Some((_, oldest_key)) = self.lru_order.pop_first() else {
                break;
            };
            if let Some(removed) = self.entries.remove(&oldest_key) {
                self.total_bytes = self.total_bytes.saturating_sub(removed.bytes);
                self.volatile_keys.remove(&oldest_key);
                self.evictions = self.evictions.saturating_add(1);
            }
        }

        let seq = self.bump_seq();
        if tier == CacheTier::Volatile {
            self.volatile_keys.insert(key.clone());
        }
        self.lru_order.insert(seq, key.clone());
        self.entries.insert(
            key,
            CacheEntry {
                value,
                bytes,
                expires_at_ms,
                seq,
            },
        );
        self.total_bytes = self.total_bytes.saturating_add(bytes);
    }

    fn remove_key(&mut self, key: &CacheKey) {
        if let Some(removed) = self.entries.remove(key) {
            self.lru_order.remove(&removed.seq);
            self.volatile_keys.remove(key);
            self.total_bytes = self.total_bytes.saturating_sub(removed.bytes);
        }
    }

    fn invalidate_volatile(&mut self) {
        let keys: Vec<CacheKey> = self.volatile_keys.drain().collect();
        for key in keys {
            if let Some(removed) = self.entries.remove(&key) {
                self.lru_order.remove(&removed.seq);
                self.total_bytes = self.total_bytes.saturating_sub(removed.bytes);
            }
        }
        self.tip_height = None;
        self.reorg_invalidations = self.reorg_invalidations.saturating_add(1);
    }

    /// Evict all cached entries (volatile AND immutable) confirmed at or above `reorg_height`,
    /// prune observed block hashes above `reorg_height`, and clamp `highest_tip` so no orphaned
    /// fork data or inflated confirmation depths survive a reorg.
    fn invalidate_from_height(&mut self, reorg_height: u32) {
        self.invalidate_volatile();
        let orphaned_keys: Vec<CacheKey> = self
            .entries
            .iter()
            .filter_map(|(k, e)| {
                let confirmed_at = match &e.value {
                    CacheValue::Tx(rtx) => match rtx.status {
                        TxStatus::Confirmed { block_height, .. } => Some(block_height),
                        _ => None,
                    },
                    CacheValue::Outspend(OutspendStatus::Spent { block_height, .. }) => {
                        *block_height
                    }
                    _ => None,
                };
                confirmed_at
                    .is_some_and(|h| h >= reorg_height)
                    .then(|| k.clone())
            })
            .collect();
        for key in orphaned_keys {
            self.remove_key(&key);
        }
        self.observed_block_hashes.retain(|&h, _| h <= reorg_height);
        if let Some(prev_tip) = self.highest_tip
            && prev_tip >= reorg_height
        {
            self.highest_tip = Some(reorg_height.saturating_sub(1));
        }
    }

    fn observe_block_hash(&mut self, height: u32, hash: BlockHash) {
        if let Some(&prev) = self.observed_block_hashes.get(&height) {
            if prev != hash {
                self.invalidate_from_height(height);
                self.observed_block_hashes.insert(height, hash);
            }
            return;
        }
        while self.observed_block_hashes.len() >= MAX_OBSERVED_BLOCK_HASHES {
            let _ = self.observed_block_hashes.pop_first();
        }
        self.observed_block_hashes.insert(height, hash);
    }

    fn observe_tip(&mut self, height: u32, now_ms: u64, ttl: Duration) {
        if let Some(prev) = self.highest_tip
            && height < prev
        {
            self.invalidate_from_height(height.saturating_add(1));
        }
        self.highest_tip = Some(height);
        if !ttl.is_zero() {
            let exp = now_ms.saturating_add(duration_ms(ttl));
            self.tip_height = Some((height, exp));
        }
    }

    fn clear(&mut self) {
        self.entries.clear();
        self.lru_order.clear();
        self.volatile_keys.clear();
        self.total_bytes = 0;
        self.tip_height = None;
        self.highest_tip = None;
        self.observed_block_hashes.clear();
    }

    fn bump_seq(&mut self) -> u64 {
        self.next_seq = self.next_seq.saturating_add(1);
        self.next_seq
    }
}

type FlightResult<V> = Option<Result<V, BlockchainError>>;
type FlightMap<K, V> = Arc<StdMutex<HashMap<K, watch::Receiver<FlightResult<V>>>>>;

/// Cancellation-safe singleflight table coalescing concurrent identical lookups.
struct InFlightTable<K, V>
where
    K: Eq + Hash + Clone,
    V: Clone,
{
    slots: FlightMap<K, V>,
}

impl<K, V> Default for InFlightTable<K, V>
where
    K: Eq + Hash + Clone,
    V: Clone,
{
    fn default() -> Self {
        Self {
            slots: Arc::new(StdMutex::new(HashMap::new())),
        }
    }
}

enum FlightRole<K, V>
where
    K: Eq + Hash + Clone,
    V: Clone,
{
    Leader(LeaderGuard<K, V>),
    Follower(watch::Receiver<FlightResult<V>>),
}

struct LeaderGuard<K, V>
where
    K: Eq + Hash + Clone,
    V: Clone,
{
    slots: FlightMap<K, V>,
    key: K,
    tx: Option<watch::Sender<FlightResult<V>>>,
    finished: bool,
}

impl<K, V> LeaderGuard<K, V>
where
    K: Eq + Hash + Clone,
    V: Clone,
{
    fn finish(mut self, result: Result<V, BlockchainError>) -> Result<V, BlockchainError> {
        {
            let mut map = lock_recover(&self.slots);
            map.remove(&self.key);
        }
        if let Some(tx) = self.tx.take() {
            let _ = tx.send(Some(result.clone()));
        }
        self.finished = true;
        result
    }
}

impl<K, V> Drop for LeaderGuard<K, V>
where
    K: Eq + Hash + Clone,
    V: Clone,
{
    fn drop(&mut self) {
        if !self.finished {
            // Leader future was dropped/cancelled mid-flight: clean up slot and drop `tx`
            // so waiting followers wake immediately and retry instead of hanging.
            let mut map = lock_recover(&self.slots);
            map.remove(&self.key);
            drop(self.tx.take());
        }
    }
}

impl<K, V> InFlightTable<K, V>
where
    K: Eq + Hash + Clone,
    V: Clone,
{
    fn acquire(&self, key: K) -> FlightRole<K, V> {
        let mut map = lock_recover(&self.slots);
        if let Some(rx) = map.get(&key) {
            return FlightRole::Follower(rx.clone());
        }
        let (tx, rx) = watch::channel(None);
        map.insert(key.clone(), rx);
        FlightRole::Leader(LeaderGuard {
            slots: Arc::clone(&self.slots),
            key,
            tx: Some(tx),
            finished: false,
        })
    }
}

fn lock_recover<T>(mutex: &StdMutex<T>) -> std::sync::MutexGuard<'_, T> {
    match mutex.lock() {
        Ok(g) => g,
        Err(poisoned) => poisoned.into_inner(),
    }
}

/// Generic reorg-safe, byte-bounded caching decorator wrapping any [`BlockchainDataSource`].
pub struct CachingDataSource<C> {
    inner: C,
    config: CacheConfig,
    clock: Arc<dyn Clock>,
    state: Mutex<CacheState>,
    hits: AtomicU64,
    misses: AtomicU64,
    coalesced: AtomicU64,
    tx_inflight: InFlightTable<Txid, ResolvedTransaction>,
    outspend_inflight: InFlightTable<OutPoint, OutspendStatus>,
}

impl<C: BlockchainDataSource> fmt::Debug for CachingDataSource<C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CachingDataSource")
            .field("inner_backend", &self.inner.backend_name())
            .field("network", &self.inner.network())
            .field("privacy_tier", &self.inner.privacy_tier())
            .field("config", &self.config)
            .finish()
    }
}

impl<C> CachingDataSource<C> {
    /// Wrap `inner` with default [`CacheConfig`] (48 MiB budget, 6-conf finality, unspent uncached).
    #[must_use]
    pub fn new(inner: C) -> Self {
        Self::with_config(inner, CacheConfig::default())
    }

    /// Wrap `inner` with an explicit [`CacheConfig`].
    #[must_use]
    pub fn with_config(inner: C, config: CacheConfig) -> Self {
        Self::with_clock(inner, config, Arc::new(SystemClock::new()))
    }

    /// Wrap `inner` with a custom [`Clock`] implementation (useful for deterministic TTL tests).
    #[must_use]
    pub fn with_clock(inner: C, config: CacheConfig, clock: Arc<dyn Clock>) -> Self {
        Self {
            inner,
            config,
            clock,
            state: Mutex::new(CacheState::default()),
            hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
            coalesced: AtomicU64::new(0),
            tx_inflight: InFlightTable::default(),
            outspend_inflight: InFlightTable::default(),
        }
    }

    /// Borrow the wrapped inner data source.
    #[must_use]
    pub const fn inner(&self) -> &C {
        &self.inner
    }

    /// Snapshot current cache statistics and estimated byte footprint.
    pub async fn stats(&self) -> CacheStats {
        let state = self.state.lock().await;
        CacheStats {
            hits: self.hits.load(Ordering::Relaxed),
            misses: self.misses.load(Ordering::Relaxed),
            coalesced: self.coalesced.load(Ordering::Relaxed),
            evictions: state.evictions,
            reorg_invalidations: state.reorg_invalidations,
            estimated_bytes: state.total_bytes,
            entries: state.entries.len(),
        }
    }

    /// Clear all cached entries and reorg tracking state.
    pub async fn clear(&self) {
        let mut state = self.state.lock().await;
        state.clear();
    }

    fn store_tx_locked(&self, state: &mut CacheState, rtx: &ResolvedTransaction, now_ms: u64) {
        let finality = self.config.finality_confirmations.max(1);
        let mut is_immutable = false;
        if let TxStatus::Confirmed {
            block_height,
            confirmations,
            block_hash,
            ..
        } = &rtx.status
        {
            if let Some(bh) = block_hash {
                state.observe_block_hash(*block_height, *bh);
            }
            if let Some(confs) = *confirmations
                && confs >= 1
            {
                let implied_tip = block_height.saturating_add(confs.saturating_sub(1));
                state.highest_tip = Some(
                    state
                        .highest_tip
                        .map_or(implied_tip, |t| t.max(implied_tip)),
                );
            }
            let effective_confs = (*confirmations).or_else(|| {
                state
                    .highest_tip
                    .and_then(|tip| tip.checked_sub(*block_height))
                    .map(|d| d.saturating_add(1))
            });
            // Never permanently pin an incomplete transaction with missing prevouts into the
            // TTL-free immutable tier (prevents transient parent lookup errors from sticking).
            if (rtx.is_coinbase() || rtx.has_all_prevouts())
                && effective_confs.is_some_and(|c| c >= finality)
            {
                is_immutable = true;
            }
        }

        let (tier, expires_at) = if is_immutable {
            (CacheTier::Immutable, None)
        } else if self.config.volatile_tx_ttl.is_zero() {
            return;
        } else {
            (
                CacheTier::Volatile,
                Some(now_ms.saturating_add(duration_ms(self.config.volatile_tx_ttl))),
            )
        };

        let bytes = estimate_tx_bytes(rtx);
        state.insert(
            CacheKey::Tx(rtx.txid),
            CacheValue::Tx(rtx.clone()),
            bytes,
            tier,
            expires_at,
            self.config.max_bytes,
        );
    }

    fn store_outspend_locked(
        &self,
        state: &mut CacheState,
        outpoint: OutPoint,
        status: &OutspendStatus,
        now_ms: u64,
    ) {
        let (tier, expires_at) = match status {
            OutspendStatus::Unspent => {
                if self.config.unspent_ttl.is_zero() {
                    return;
                }
                (
                    CacheTier::Volatile,
                    Some(now_ms.saturating_add(duration_ms(self.config.unspent_ttl))),
                )
            }
            OutspendStatus::Spent { block_height, .. } => {
                let finality = self.config.finality_confirmations.max(1);
                let confirmed_deep = block_height.and_then(|h| {
                    state
                        .highest_tip
                        .and_then(|tip| tip.checked_sub(h))
                        .map(|d| d.saturating_add(1))
                });
                if confirmed_deep.is_some_and(|c| c >= finality) {
                    (CacheTier::Immutable, None)
                } else if self.config.volatile_outspend_ttl.is_zero() {
                    return;
                } else {
                    (
                        CacheTier::Volatile,
                        Some(now_ms.saturating_add(duration_ms(self.config.volatile_outspend_ttl))),
                    )
                }
            }
        };

        state.insert(
            CacheKey::Outspend(outpoint),
            CacheValue::Outspend(status.clone()),
            128,
            tier,
            expires_at,
            self.config.max_bytes,
        );
    }
}

#[async_trait]
impl<C: BlockchainDataSource> BlockchainDataSource for CachingDataSource<C> {
    fn backend_name(&self) -> &'static str {
        self.inner.backend_name()
    }

    fn network(&self) -> Network {
        self.inner.network()
    }

    fn privacy_tier(&self) -> PrivacyTier {
        self.inner.privacy_tier()
    }

    fn capabilities(&self) -> DataSourceCapabilities {
        self.inner.capabilities()
    }

    async fn get_resolved_transaction(
        &self,
        txid: &Txid,
    ) -> Result<ResolvedTransaction, BlockchainError> {
        loop {
            let now_ms = self.clock.now_ms();
            {
                let mut state = self.state.lock().await;
                if let Some(CacheValue::Tx(rtx)) = state.touch_and_get(&CacheKey::Tx(*txid), now_ms)
                {
                    self.hits.fetch_add(1, Ordering::Relaxed);
                    return Ok(rtx);
                }
            }

            if !self.config.singleflight {
                self.misses.fetch_add(1, Ordering::Relaxed);
                let res = self.inner.get_resolved_transaction(txid).await;
                if let Ok(ref rtx) = res {
                    let mut state = self.state.lock().await;
                    self.store_tx_locked(&mut state, rtx, self.clock.now_ms());
                }
                return res;
            }

            match self.tx_inflight.acquire(*txid) {
                FlightRole::Leader(guard) => {
                    // Re-check cache after becoming leader to avoid a duplicate upstream call
                    // when a previous leader populated the cache right before `acquire`.
                    let recheck_ms = self.clock.now_ms();
                    {
                        let mut state = self.state.lock().await;
                        if let Some(CacheValue::Tx(rtx)) =
                            state.touch_and_get(&CacheKey::Tx(*txid), recheck_ms)
                        {
                            self.hits.fetch_add(1, Ordering::Relaxed);
                            return guard.finish(Ok(rtx));
                        }
                    }
                    self.misses.fetch_add(1, Ordering::Relaxed);
                    let res = self.inner.get_resolved_transaction(txid).await;
                    if let Ok(ref rtx) = res {
                        let mut state = self.state.lock().await;
                        self.store_tx_locked(&mut state, rtx, self.clock.now_ms());
                    }
                    return guard.finish(res);
                }
                FlightRole::Follower(mut rx) => {
                    if let Some(res) = rx.borrow().clone() {
                        self.coalesced.fetch_add(1, Ordering::Relaxed);
                        return res;
                    }
                    if rx.changed().await.is_ok()
                        && let Some(res) = rx.borrow().clone()
                    {
                        self.coalesced.fetch_add(1, Ordering::Relaxed);
                        return res;
                    }
                    // Leader was cancelled before completing; loop and retry cleanly.
                }
            }
        }
    }

    async fn get_resolved_transactions_batch(
        &self,
        txids: &[Txid],
    ) -> Vec<(Txid, Result<ResolvedTransaction, BlockchainError>)> {
        if txids.is_empty() {
            return Vec::new();
        }

        let now_ms = self.clock.now_ms();
        let mut results: Vec<Option<Result<ResolvedTransaction, BlockchainError>>> =
            (0..txids.len()).map(|_| None).collect();
        let mut miss_positions: HashMap<Txid, Vec<usize>> = HashMap::new();
        let mut unique_misses: Vec<Txid> = Vec::new();

        {
            let mut state = self.state.lock().await;
            for (idx, &txid) in txids.iter().enumerate() {
                if let Some(CacheValue::Tx(rtx)) = state.touch_and_get(&CacheKey::Tx(txid), now_ms)
                {
                    self.hits.fetch_add(1, Ordering::Relaxed);
                    results[idx] = Some(Ok(rtx));
                } else {
                    let positions = miss_positions.entry(txid).or_default();
                    if positions.is_empty() {
                        unique_misses.push(txid);
                    }
                    positions.push(idx);
                }
            }
        }

        if !unique_misses.is_empty() {
            self.misses
                .fetch_add(unique_misses.len() as u64, Ordering::Relaxed);
            let fetched = self
                .inner
                .get_resolved_transactions_batch(&unique_misses)
                .await;
            let after_ms = self.clock.now_ms();

            let mut state = self.state.lock().await;
            for (txid, res) in fetched {
                if let Ok(ref rtx) = res {
                    self.store_tx_locked(&mut state, rtx, after_ms);
                }
                if let Some(positions) = miss_positions.remove(&txid) {
                    for pos in positions {
                        results[pos] = Some(res.clone());
                    }
                }
            }
        }

        txids
            .iter()
            .zip(results)
            .map(|(&txid, slot)| {
                (
                    txid,
                    slot.unwrap_or_else(|| {
                        Err(BlockchainError::Transport(format!(
                            "missing batch transaction result for {txid}"
                        )))
                    }),
                )
            })
            .collect()
    }

    async fn get_outspend(&self, outpoint: &OutPoint) -> Result<OutspendStatus, BlockchainError> {
        loop {
            let now_ms = self.clock.now_ms();
            {
                let mut state = self.state.lock().await;
                if let Some(CacheValue::Outspend(st)) =
                    state.touch_and_get(&CacheKey::Outspend(*outpoint), now_ms)
                {
                    self.hits.fetch_add(1, Ordering::Relaxed);
                    return Ok(st);
                }
            }

            if !self.config.singleflight {
                self.misses.fetch_add(1, Ordering::Relaxed);
                let res = self.inner.get_outspend(outpoint).await;
                if let Ok(ref st) = res {
                    let mut state = self.state.lock().await;
                    self.store_outspend_locked(&mut state, *outpoint, st, self.clock.now_ms());
                }
                return res;
            }

            match self.outspend_inflight.acquire(*outpoint) {
                FlightRole::Leader(guard) => {
                    let recheck_ms = self.clock.now_ms();
                    {
                        let mut state = self.state.lock().await;
                        if let Some(CacheValue::Outspend(st)) =
                            state.touch_and_get(&CacheKey::Outspend(*outpoint), recheck_ms)
                        {
                            self.hits.fetch_add(1, Ordering::Relaxed);
                            return guard.finish(Ok(st));
                        }
                    }
                    self.misses.fetch_add(1, Ordering::Relaxed);
                    let res = self.inner.get_outspend(outpoint).await;
                    if let Ok(ref st) = res {
                        let mut state = self.state.lock().await;
                        self.store_outspend_locked(&mut state, *outpoint, st, self.clock.now_ms());
                    }
                    return guard.finish(res);
                }
                FlightRole::Follower(mut rx) => {
                    if let Some(res) = rx.borrow().clone() {
                        self.coalesced.fetch_add(1, Ordering::Relaxed);
                        return res;
                    }
                    if rx.changed().await.is_ok()
                        && let Some(res) = rx.borrow().clone()
                    {
                        self.coalesced.fetch_add(1, Ordering::Relaxed);
                        return res;
                    }
                }
            }
        }
    }

    async fn get_tx_outspends(
        &self,
        txid: &Txid,
        output_scripts: Option<&[ScriptBuf]>,
    ) -> Result<Vec<OutspendStatus>, BlockchainError> {
        // When `output_scripts` gives us the exact output count, try serving every vout from cache.
        if let Some(scripts) = output_scripts {
            let now_ms = self.clock.now_ms();
            let mut cached = Vec::with_capacity(scripts.len());
            let mut all_hit = true;
            {
                let mut state = self.state.lock().await;
                for vout_idx in 0..scripts.len() {
                    let Ok(vout) = u32::try_from(vout_idx) else {
                        all_hit = false;
                        break;
                    };
                    let op = OutPoint { txid: *txid, vout };
                    if let Some(CacheValue::Outspend(st)) =
                        state.touch_and_get(&CacheKey::Outspend(op), now_ms)
                    {
                        cached.push(st);
                    } else {
                        all_hit = false;
                        break;
                    }
                }
            }
            if all_hit && cached.len() == scripts.len() {
                self.hits.fetch_add(1, Ordering::Relaxed);
                return Ok(cached);
            }
        }

        self.misses.fetch_add(1, Ordering::Relaxed);
        let outspends = self.inner.get_tx_outspends(txid, output_scripts).await?;
        let after_ms = self.clock.now_ms();
        {
            let mut state = self.state.lock().await;
            for (vout_idx, st) in outspends.iter().enumerate() {
                if let Ok(vout) = u32::try_from(vout_idx) {
                    self.store_outspend_locked(
                        &mut state,
                        OutPoint { txid: *txid, vout },
                        st,
                        after_ms,
                    );
                }
            }
        }
        Ok(outspends)
    }

    async fn get_outspends_batch(
        &self,
        outpoints: &[OutPoint],
    ) -> Vec<(OutPoint, Result<OutspendStatus, BlockchainError>)> {
        if outpoints.is_empty() {
            return Vec::new();
        }

        let now_ms = self.clock.now_ms();
        let mut results: Vec<Option<Result<OutspendStatus, BlockchainError>>> =
            (0..outpoints.len()).map(|_| None).collect();
        let mut miss_positions: HashMap<OutPoint, Vec<usize>> = HashMap::new();
        let mut unique_misses: Vec<OutPoint> = Vec::new();

        {
            let mut state = self.state.lock().await;
            for (idx, &op) in outpoints.iter().enumerate() {
                if let Some(CacheValue::Outspend(st)) =
                    state.touch_and_get(&CacheKey::Outspend(op), now_ms)
                {
                    self.hits.fetch_add(1, Ordering::Relaxed);
                    results[idx] = Some(Ok(st));
                } else {
                    let positions = miss_positions.entry(op).or_default();
                    if positions.is_empty() {
                        unique_misses.push(op);
                    }
                    positions.push(idx);
                }
            }
        }

        if !unique_misses.is_empty() {
            self.misses
                .fetch_add(unique_misses.len() as u64, Ordering::Relaxed);
            let fetched = self.inner.get_outspends_batch(&unique_misses).await;
            let after_ms = self.clock.now_ms();

            let mut state = self.state.lock().await;
            for (op, res) in fetched {
                if let Ok(ref st) = res {
                    self.store_outspend_locked(&mut state, op, st, after_ms);
                }
                if let Some(positions) = miss_positions.remove(&op) {
                    for pos in positions {
                        results[pos] = Some(res.clone());
                    }
                }
            }
        }

        outpoints
            .iter()
            .zip(results)
            .map(|(&op, slot)| {
                (
                    op,
                    slot.unwrap_or_else(|| {
                        Err(BlockchainError::Transport(format!(
                            "missing batch outspend result for {op}"
                        )))
                    }),
                )
            })
            .collect()
    }

    async fn get_script_history(
        &self,
        script_pubkey: &Script,
        limit: usize,
        cursor: Option<&str>,
    ) -> Result<ScriptHistoryPage, BlockchainError> {
        let key = CacheKey::ScriptHistory {
            script_sha256: <sha256::Hash as BitcoinHash>::hash(script_pubkey.as_bytes())
                .to_byte_array(),
            limit,
            cursor: cursor.map(str::to_string),
        };

        let now_ms = self.clock.now_ms();
        {
            let mut state = self.state.lock().await;
            if let Some(CacheValue::ScriptHistory(page)) = state.touch_and_get(&key, now_ms) {
                self.hits.fetch_add(1, Ordering::Relaxed);
                return Ok(page);
            }
        }

        self.misses.fetch_add(1, Ordering::Relaxed);
        let page = self
            .inner
            .get_script_history(script_pubkey, limit, cursor)
            .await?;

        if !self.config.script_history_ttl.is_zero() {
            let after_ms = self.clock.now_ms();
            let bytes = estimate_history_bytes(&page);
            let mut state = self.state.lock().await;
            state.insert(
                key,
                CacheValue::ScriptHistory(page.clone()),
                bytes,
                CacheTier::Volatile,
                Some(after_ms.saturating_add(duration_ms(self.config.script_history_ttl))),
                self.config.max_bytes,
            );
        }

        Ok(page)
    }

    async fn get_tip_height(&self) -> Result<u32, BlockchainError> {
        let now_ms = self.clock.now_ms();
        {
            let state = self.state.lock().await;
            if let Some((height, exp)) = state.tip_height
                && now_ms < exp
            {
                self.hits.fetch_add(1, Ordering::Relaxed);
                return Ok(height);
            }
        }

        self.misses.fetch_add(1, Ordering::Relaxed);
        let height = self.inner.get_tip_height().await?;
        let after_ms = self.clock.now_ms();
        {
            let mut state = self.state.lock().await;
            state.observe_tip(height, after_ms, self.config.tip_height_ttl);
        }
        Ok(height)
    }
}

fn duration_ms(dur: Duration) -> u64 {
    u64::try_from(dur.as_millis()).unwrap_or(u64::MAX)
}

fn estimate_tx_bytes(rtx: &ResolvedTransaction) -> usize {
    rtx.tx
        .total_size()
        .saturating_add(rtx.inputs.len().saturating_mul(128))
        .saturating_add(256)
}

fn estimate_history_bytes(page: &ScriptHistoryPage) -> usize {
    page.txids
        .len()
        .saturating_mul(32)
        .saturating_add(page.next_cursor.as_ref().map_or(0, String::len))
        .saturating_add(128)
}
