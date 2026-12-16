//! Capability-aware [`CompositeDataSource`] combining a primary backend (typically
//! sovereign Bitcoin Core RPC) with a secondary indexer (typically Electrs, Fulcrum,
//! or Esplora).
//!
//! Enforces matching Bitcoin networks at construction, advertises the worst-case
//! (most-exposed) [`PrivacyTier`] across both backends, merges [`DataSourceCapabilities`],
//! and prevents silent privacy-downgrading fallbacks.

use std::fmt;

use async_trait::async_trait;
use bitcoin::{Network, OutPoint, Script, ScriptBuf, Txid};
use pathfinder_core::{
    BlockchainDataSource, BlockchainError, Capability, DataSourceCapabilities, OutspendStatus,
    PrivacyTier, ResolvedTransaction, ScriptHistoryPage,
};

/// Fallback behavior when the primary backend fails an operation it claims to support.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum FallbackPolicy {
    /// Fall back from primary to secondary ONLY when the primary lacks the required
    /// capability or returns [`BlockchainError::UnsupportedCapability`] (default).
    ///
    /// Never leaks a local `NotFound` or `Transport` error to a secondary backend.
    #[default]
    UnsupportedOnly,
    /// Also fall back on [`BlockchainError::Transport`] errors, strictly limited to cases
    /// where the secondary backend is at least as private as the primary backend.
    ///
    /// If the secondary has a worse [`PrivacyTier`] (for example, `PublicThirdParty` paired
    /// with a `SovereignLocal` primary), transport fallback is still refused to prevent
    /// silent txid leakage during local node hiccups.
    OnTransportErrorSameTier,
}

/// Composes a primary [`BlockchainDataSource`] (`P`) with a secondary indexer (`S`).
///
/// Typical sovereign stack: `CompositeDataSource<BitcoinRpcClient, ElectrumClient>`
/// routes transaction lookups and tip height to fast local Bitcoin Core while routing
/// forward outspend and script-history queries to Electrs or Fulcrum.
pub struct CompositeDataSource<P, S> {
    primary: P,
    secondary: S,
    fallback_policy: FallbackPolicy,
}

impl<P, S> fmt::Debug for CompositeDataSource<P, S>
where
    P: BlockchainDataSource,
    S: BlockchainDataSource,
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CompositeDataSource")
            .field("primary", &self.primary.backend_name())
            .field("secondary", &self.secondary.backend_name())
            .field("network", &self.network())
            .field("privacy_tier", &self.privacy_tier())
            .field("fallback_policy", &self.fallback_policy)
            .finish()
    }
}

impl<P, S> CompositeDataSource<P, S>
where
    P: BlockchainDataSource,
    S: BlockchainDataSource,
{
    /// Construct a new [`CompositeDataSource`], verifying both backends serve the same [`Network`].
    pub fn new(primary: P, secondary: S) -> Result<Self, BlockchainError> {
        if primary.network() != secondary.network() {
            return Err(BlockchainError::Transport(format!(
                "CompositeDataSource network mismatch: primary '{}' is {:?}, secondary '{}' is {:?}",
                primary.backend_name(),
                primary.network(),
                secondary.backend_name(),
                secondary.network(),
            )));
        }
        Ok(Self {
            primary,
            secondary,
            fallback_policy: FallbackPolicy::UnsupportedOnly,
        })
    }

    /// Configure the [`FallbackPolicy`] used when the primary encounters transport errors.
    #[must_use]
    pub const fn with_fallback_policy(mut self, policy: FallbackPolicy) -> Self {
        self.fallback_policy = policy;
        self
    }

    /// Borrow the primary backend.
    #[must_use]
    pub const fn primary(&self) -> &P {
        &self.primary
    }

    /// Borrow the secondary backend.
    #[must_use]
    pub const fn secondary(&self) -> &S {
        &self.secondary
    }

    /// Return `(primary_name, secondary_name)` for health/diagnostics endpoints.
    #[must_use]
    pub fn describe_backends(&self) -> (&'static str, &'static str) {
        (self.primary.backend_name(), self.secondary.backend_name())
    }

    fn allows_transport_fallback(&self) -> bool {
        self.fallback_policy == FallbackPolicy::OnTransportErrorSameTier
            && privacy_exposure_rank(self.secondary.privacy_tier())
                <= privacy_exposure_rank(self.primary.privacy_tier())
    }

    fn should_fallback_after_error(&self, err: &BlockchainError) -> bool {
        match err {
            BlockchainError::UnsupportedCapability { .. } => true,
            BlockchainError::Transport(_) => self.allows_transport_fallback(),
            _ => false,
        }
    }
}

/// Rank [`PrivacyTier`] from least exposed (`0`) to most exposed (`3`).
#[must_use]
pub const fn privacy_exposure_rank(tier: PrivacyTier) -> u8 {
    match tier {
        PrivacyTier::Offline => 0,
        PrivacyTier::SovereignLocal => 1,
        PrivacyTier::SelfHostedTor => 2,
        PrivacyTier::PublicThirdParty => 3,
        _ => 3,
    }
}

/// Return the more exposed (conservative) [`PrivacyTier`] of two backends.
#[must_use]
pub const fn worst_privacy_tier(a: PrivacyTier, b: PrivacyTier) -> PrivacyTier {
    if privacy_exposure_rank(a) >= privacy_exposure_rank(b) {
        a
    } else {
        b
    }
}

/// Merge two [`DataSourceCapabilities`] structs with logical OR per capability.
#[must_use]
pub const fn merge_capabilities(
    a: DataSourceCapabilities,
    b: DataSourceCapabilities,
) -> DataSourceCapabilities {
    DataSourceCapabilities {
        tx_lookup: a.tx_lookup || b.tx_lookup,
        inline_prevouts: a.inline_prevouts || b.inline_prevouts,
        outspend_lookup: a.outspend_lookup || b.outspend_lookup,
        address_history: a.address_history || b.address_history,
        mempool_status: a.mempool_status || b.mempool_status,
        batch_tx_lookup: a.batch_tx_lookup || b.batch_tx_lookup,
        batch_outspend_lookup: a.batch_outspend_lookup || b.batch_outspend_lookup,
    }
}

#[async_trait]
impl<P, S> BlockchainDataSource for CompositeDataSource<P, S>
where
    P: BlockchainDataSource,
    S: BlockchainDataSource,
{
    fn backend_name(&self) -> &'static str {
        "composite"
    }

    fn network(&self) -> Network {
        self.primary.network()
    }

    fn privacy_tier(&self) -> PrivacyTier {
        worst_privacy_tier(self.primary.privacy_tier(), self.secondary.privacy_tier())
    }

    fn capabilities(&self) -> DataSourceCapabilities {
        merge_capabilities(self.primary.capabilities(), self.secondary.capabilities())
    }

    async fn get_resolved_transaction(
        &self,
        txid: &Txid,
    ) -> Result<ResolvedTransaction, BlockchainError> {
        let p_caps = self.primary.capabilities();
        let s_caps = self.secondary.capabilities();

        if p_caps.tx_lookup {
            match self.primary.get_resolved_transaction(txid).await {
                Ok(tx) => return Ok(tx),
                Err(err) if s_caps.tx_lookup && self.should_fallback_after_error(&err) => {
                    return self.secondary.get_resolved_transaction(txid).await;
                }
                Err(err) => return Err(err),
            }
        }
        if s_caps.tx_lookup {
            return self.secondary.get_resolved_transaction(txid).await;
        }
        Err(BlockchainError::UnsupportedCapability {
            capability: Capability::TxLookup,
            detail: "neither primary nor secondary backend supports tx_lookup",
        })
    }

    async fn get_resolved_transactions_batch(
        &self,
        txids: &[Txid],
    ) -> Vec<(Txid, Result<ResolvedTransaction, BlockchainError>)> {
        let p_caps = self.primary.capabilities();
        let s_caps = self.secondary.capabilities();

        if p_caps.tx_lookup {
            let mut results = self.primary.get_resolved_transactions_batch(txids).await;
            if s_caps.tx_lookup {
                let mut fallback_indices = Vec::new();
                let mut fallback_txids = Vec::new();
                for (idx, (txid, res)) in results.iter().enumerate() {
                    if let Err(err) = res
                        && self.should_fallback_after_error(err)
                    {
                        fallback_indices.push(idx);
                        fallback_txids.push(*txid);
                    }
                }
                if !fallback_txids.is_empty() {
                    let secondary_res = self
                        .secondary
                        .get_resolved_transactions_batch(&fallback_txids)
                        .await;
                    for (idx, (_, res)) in fallback_indices.into_iter().zip(secondary_res) {
                        results[idx].1 = res;
                    }
                }
            }
            return results;
        }

        if s_caps.tx_lookup {
            return self.secondary.get_resolved_transactions_batch(txids).await;
        }

        txids
            .iter()
            .map(|&txid| {
                (
                    txid,
                    Err(BlockchainError::UnsupportedCapability {
                        capability: Capability::TxLookup,
                        detail: "neither primary nor secondary backend supports tx_lookup",
                    }),
                )
            })
            .collect()
    }

    async fn get_outspend(&self, outpoint: &OutPoint) -> Result<OutspendStatus, BlockchainError> {
        let p_caps = self.primary.capabilities();
        let s_caps = self.secondary.capabilities();

        if p_caps.outspend_lookup {
            match self.primary.get_outspend(outpoint).await {
                Ok(status) => return Ok(status),
                Err(err) if s_caps.outspend_lookup && self.should_fallback_after_error(&err) => {
                    return self.secondary.get_outspend(outpoint).await;
                }
                Err(err) => return Err(err),
            }
        }
        if s_caps.outspend_lookup {
            return self.secondary.get_outspend(outpoint).await;
        }
        Err(BlockchainError::UnsupportedCapability {
            capability: Capability::OutspendLookup,
            detail: "outspend_lookup requires Electrs, Fulcrum, or Esplora",
        })
    }

    async fn get_tx_outspends(
        &self,
        txid: &Txid,
        output_scripts: Option<&[ScriptBuf]>,
    ) -> Result<Vec<OutspendStatus>, BlockchainError> {
        let p_caps = self.primary.capabilities();
        let s_caps = self.secondary.capabilities();

        if p_caps.batch_outspend_lookup {
            match self.primary.get_tx_outspends(txid, output_scripts).await {
                Ok(out) => return Ok(out),
                Err(err)
                    if s_caps.batch_outspend_lookup && self.should_fallback_after_error(&err) => {}
                Err(err) => return Err(err),
            }
        }

        if s_caps.batch_outspend_lookup {
            // Core + Electrum optimization: when caller omitted `output_scripts` and the
            // secondary indexer does not return inline prevouts (Electrum), resolve the
            // output scripts from fast local `primary` so Electrum avoids an extra tx fetch.
            if output_scripts.is_none()
                && p_caps.tx_lookup
                && !s_caps.inline_prevouts
                && let Ok(rtx) = self.primary.get_resolved_transaction(txid).await
            {
                let scripts: Vec<ScriptBuf> = rtx
                    .tx
                    .output
                    .iter()
                    .map(|o| o.script_pubkey.clone())
                    .collect();
                return self.secondary.get_tx_outspends(txid, Some(&scripts)).await;
            }
            return self.secondary.get_tx_outspends(txid, output_scripts).await;
        }

        Err(BlockchainError::UnsupportedCapability {
            capability: Capability::BatchOutspendLookup,
            detail: "get_tx_outspends requires Electrs, Fulcrum, or Esplora",
        })
    }

    async fn get_outspends_batch(
        &self,
        outpoints: &[OutPoint],
    ) -> Vec<(OutPoint, Result<OutspendStatus, BlockchainError>)> {
        let p_caps = self.primary.capabilities();
        let s_caps = self.secondary.capabilities();

        if p_caps.outspend_lookup {
            let mut results = self.primary.get_outspends_batch(outpoints).await;
            if s_caps.outspend_lookup {
                let mut fallback_indices = Vec::new();
                let mut fallback_ops = Vec::new();
                for (idx, (op, res)) in results.iter().enumerate() {
                    if let Err(err) = res
                        && self.should_fallback_after_error(err)
                    {
                        fallback_indices.push(idx);
                        fallback_ops.push(*op);
                    }
                }
                if !fallback_ops.is_empty() {
                    let secondary_res = self.secondary.get_outspends_batch(&fallback_ops).await;
                    for (idx, (_, res)) in fallback_indices.into_iter().zip(secondary_res) {
                        results[idx].1 = res;
                    }
                }
            }
            return results;
        }

        if s_caps.outspend_lookup {
            return self.secondary.get_outspends_batch(outpoints).await;
        }

        outpoints
            .iter()
            .map(|&op| {
                (
                    op,
                    Err(BlockchainError::UnsupportedCapability {
                        capability: Capability::OutspendLookup,
                        detail: "outspend_lookup requires Electrs, Fulcrum, or Esplora",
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
        let p_caps = self.primary.capabilities();
        let s_caps = self.secondary.capabilities();

        if p_caps.address_history {
            match self
                .primary
                .get_script_history(script_pubkey, limit, cursor)
                .await
            {
                Ok(page) => return Ok(page),
                Err(err) if s_caps.address_history && self.should_fallback_after_error(&err) => {
                    return self
                        .secondary
                        .get_script_history(script_pubkey, limit, cursor)
                        .await;
                }
                Err(err) => return Err(err),
            }
        }
        if s_caps.address_history {
            return self
                .secondary
                .get_script_history(script_pubkey, limit, cursor)
                .await;
        }
        Err(BlockchainError::UnsupportedCapability {
            capability: Capability::AddressHistory,
            detail: "address_history requires Electrs, Fulcrum, or Esplora",
        })
    }

    async fn get_tip_height(&self) -> Result<u32, BlockchainError> {
        match self.primary.get_tip_height().await {
            Ok(h) => Ok(h),
            Err(err) if self.should_fallback_after_error(&err) => {
                self.secondary.get_tip_height().await
            }
            Err(err) => Err(err),
        }
    }
}
