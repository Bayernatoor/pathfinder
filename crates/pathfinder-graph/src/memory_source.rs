//! Pure, zero-I/O [`InMemoryDataSource`] implementing [`BlockchainDataSource`].
//!
//! Works identically on native and `wasm32-unknown-unknown` to power offline
//! multi-hop case studies (e.g., browser Privacy Lab bundles) and deterministic
//! adversarial tests without any network or async runtime dependencies.

use std::collections::{BTreeMap, BTreeSet};

use async_trait::async_trait;
use bitcoin::{Network, OutPoint, Script, ScriptBuf, Txid};
use pathfinder_core::{
    BlockchainDataSource, BlockchainError, Capability, DataSourceCapabilities, OutspendStatus,
    PrivacyTier, ResolvedTransaction, ScriptHistoryPage, TxStatus,
};

/// Pure in-memory [`BlockchainDataSource`] backed by a deterministic map of
/// [`ResolvedTransaction`]s, with automatically derived outspend and script-history indices.
#[derive(Debug, Clone)]
pub struct InMemoryDataSource {
    network: Network,
    tip_height: Option<u32>,
    privacy_tier: PrivacyTier,
    capabilities: DataSourceCapabilities,
    txs: BTreeMap<Txid, ResolvedTransaction>,
    outspends: BTreeMap<OutPoint, OutspendStatus>,
    script_history: BTreeMap<ScriptBuf, Vec<Txid>>,
}

impl InMemoryDataSource {
    /// Construct an empty in-memory data source with full offline capabilities.
    #[must_use]
    pub fn new(network: Network, tip_height: Option<u32>) -> Self {
        Self {
            network,
            tip_height,
            privacy_tier: PrivacyTier::Offline,
            capabilities: DataSourceCapabilities {
                tx_lookup: true,
                inline_prevouts: true,
                outspend_lookup: true,
                address_history: true,
                mempool_status: true,
                batch_tx_lookup: true,
                batch_outspend_lookup: true,
            },
            txs: BTreeMap::new(),
            outspends: BTreeMap::new(),
            script_history: BTreeMap::new(),
        }
    }

    /// Build an in-memory data source preloaded with a set of resolved transactions.
    #[must_use]
    pub fn from_transactions(
        network: Network,
        tip_height: Option<u32>,
        txs: impl IntoIterator<Item = ResolvedTransaction>,
    ) -> Self {
        let mut ds = Self::new(network, tip_height);
        for rtx in txs {
            ds.insert_transaction(rtx);
        }
        ds
    }

    /// Override advertised [`DataSourceCapabilities`] (useful for simulating Core-only
    /// or non-batching backends).
    #[must_use]
    pub const fn with_capabilities(mut self, capabilities: DataSourceCapabilities) -> Self {
        self.capabilities = capabilities;
        self
    }

    /// Convenience builder simulating a Bitcoin Core RPC-only backend without an outspend index.
    #[must_use]
    pub const fn without_outspend_lookup(mut self) -> Self {
        self.capabilities.outspend_lookup = false;
        self.capabilities.batch_outspend_lookup = false;
        self.capabilities.address_history = false;
        self
    }

    /// Override advertised [`PrivacyTier`].
    #[must_use]
    pub const fn with_privacy_tier(mut self, privacy_tier: PrivacyTier) -> Self {
        self.privacy_tier = privacy_tier;
        self
    }

    /// Insert a resolved transaction and update derived outspend and script-history indices.
    pub fn insert_transaction(&mut self, rtx: ResolvedTransaction) {
        let txid = rtx.txid;
        let block_height = match rtx.status {
            TxStatus::Confirmed { block_height, .. } => Some(block_height),
            _ => None,
        };

        // Record outputs as Unspent unless already spent by another loaded tx.
        for vout_idx in 0..rtx.tx.output.len() {
            let vout = u32::try_from(vout_idx).unwrap_or(u32::MAX);
            self.outspends
                .entry(OutPoint { txid, vout })
                .or_insert(OutspendStatus::Unspent);
        }

        // Mark referenced input outpoints as Spent, deterministically preferring confirmed
        // spends over unconfirmed RBF conflicts regardless of insertion order.
        if !rtx.is_coinbase() {
            for (vin_idx, input) in rtx.inputs.iter().enumerate() {
                let vin = u32::try_from(vin_idx).unwrap_or(u32::MAX);
                let candidate = OutspendStatus::Spent {
                    txid,
                    vin,
                    block_height,
                };
                let should_replace = match self.outspends.get(&input.outpoint) {
                    None | Some(OutspendStatus::Unspent) => true,
                    Some(OutspendStatus::Spent {
                        block_height: existing_h,
                        txid: existing_txid,
                        ..
                    }) => match (existing_h, block_height) {
                        (Some(_), None) => false,
                        (None, Some(_)) => true,
                        (Some(eh), Some(nh)) => (nh, txid) < (*eh, *existing_txid),
                        (None, None) => txid < *existing_txid,
                    },
                };
                if should_replace {
                    self.outspends.insert(input.outpoint, candidate);
                }
            }
        }

        // Index script history across resolved input prevouts and outputs.
        let mut touched_scripts: BTreeSet<ScriptBuf> = BTreeSet::new();
        for input in &rtx.inputs {
            if let Some(ref prevout) = input.prevout {
                touched_scripts.insert(prevout.script_pubkey.clone());
            }
        }
        for output in &rtx.tx.output {
            touched_scripts.insert(output.script_pubkey.clone());
        }
        for script in touched_scripts {
            let hist = self.script_history.entry(script).or_default();
            if !hist.contains(&txid) {
                hist.push(txid);
                hist.sort();
            }
        }

        self.txs.insert(txid, rtx);
    }
}

#[cfg_attr(target_arch = "wasm32", async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait)]
impl BlockchainDataSource for InMemoryDataSource {
    fn backend_name(&self) -> &'static str {
        "in-memory"
    }

    fn network(&self) -> Network {
        self.network
    }

    fn privacy_tier(&self) -> PrivacyTier {
        self.privacy_tier
    }

    fn capabilities(&self) -> DataSourceCapabilities {
        self.capabilities
    }

    async fn get_resolved_transaction(
        &self,
        txid: &Txid,
    ) -> Result<ResolvedTransaction, BlockchainError> {
        if !self.capabilities.tx_lookup {
            return Err(BlockchainError::UnsupportedCapability {
                capability: Capability::TxLookup,
                detail: "tx_lookup disabled on InMemoryDataSource",
            });
        }
        self.txs
            .get(txid)
            .cloned()
            .ok_or_else(|| BlockchainError::NotFound(format!("transaction {txid} not in memory")))
    }

    async fn get_outspend(&self, outpoint: &OutPoint) -> Result<OutspendStatus, BlockchainError> {
        if !self.capabilities.outspend_lookup {
            return Err(BlockchainError::UnsupportedCapability {
                capability: Capability::OutspendLookup,
                detail: "outspend_lookup disabled on InMemoryDataSource",
            });
        }
        let Some(rtx) = self.txs.get(&outpoint.txid) else {
            return Err(BlockchainError::NotFound(format!(
                "outpoint {outpoint} funding tx not in memory"
            )));
        };
        let vout_idx = usize::try_from(outpoint.vout).unwrap_or(usize::MAX);
        if vout_idx >= rtx.tx.output.len() {
            return Err(BlockchainError::NotFound(format!(
                "outpoint {outpoint} vout out of bounds (tx has {} outputs)",
                rtx.tx.output.len()
            )));
        }
        Ok(self
            .outspends
            .get(outpoint)
            .cloned()
            .unwrap_or(OutspendStatus::Unspent))
    }

    async fn get_tx_outspends(
        &self,
        txid: &Txid,
        _output_scripts: Option<&[ScriptBuf]>,
    ) -> Result<Vec<OutspendStatus>, BlockchainError> {
        if !self.capabilities.outspend_lookup || !self.capabilities.batch_outspend_lookup {
            return Err(BlockchainError::UnsupportedCapability {
                capability: Capability::BatchOutspendLookup,
                detail: "batch_outspend_lookup disabled on InMemoryDataSource",
            });
        }
        let Some(rtx) = self.txs.get(txid) else {
            return Err(BlockchainError::NotFound(format!(
                "transaction {txid} not in memory"
            )));
        };
        let mut statuses = Vec::with_capacity(rtx.tx.output.len());
        for vout_idx in 0..rtx.tx.output.len() {
            let vout = u32::try_from(vout_idx).unwrap_or(u32::MAX);
            let op = OutPoint { txid: *txid, vout };
            statuses.push(
                self.outspends
                    .get(&op)
                    .cloned()
                    .unwrap_or(OutspendStatus::Unspent),
            );
        }
        Ok(statuses)
    }

    async fn get_script_history(
        &self,
        script_pubkey: &Script,
        limit: usize,
        cursor: Option<&str>,
    ) -> Result<ScriptHistoryPage, BlockchainError> {
        if !self.capabilities.address_history {
            return Err(BlockchainError::UnsupportedCapability {
                capability: Capability::AddressHistory,
                detail: "address_history disabled on InMemoryDataSource",
            });
        }
        let all = self
            .script_history
            .get(script_pubkey)
            .map_or(&[][..], Vec::as_slice);
        let start = match cursor {
            Some(c) => c.parse::<usize>().map_err(|_| {
                BlockchainError::Decode(format!("invalid InMemoryDataSource cursor: {c}"))
            })?,
            None => 0,
        };
        if start >= all.len() || limit == 0 {
            return Ok(ScriptHistoryPage {
                txids: Vec::new(),
                next_cursor: None,
                truncated: start < all.len() && limit == 0,
            });
        }
        let end = start.saturating_add(limit).min(all.len());
        let truncated = end < all.len();
        Ok(ScriptHistoryPage {
            txids: all[start..end].to_vec(),
            next_cursor: truncated.then(|| end.to_string()),
            truncated,
        })
    }

    async fn get_tip_height(&self) -> Result<u32, BlockchainError> {
        self.tip_height
            .ok_or_else(|| BlockchainError::NotFound("tip height not configured".to_string()))
    }
}
