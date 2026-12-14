//! Capability-aware `BlockchainDataSource` & `LabelProvider` seams.
//!
//! Backends (Bitcoin Core RPC, Electrs/Fulcrum, Esplora, Composite, and
//! CachingDataSource decorator) implement [`BlockchainDataSource`] in
//! `pathfinder-net` without ever panicking with `todo!()`. Unsupported
//! operations return [`BlockchainError::UnsupportedCapability`].

use std::collections::BTreeMap;
use std::str::FromStr;

use async_trait::async_trait;
use bitcoin::{Network, OutPoint, Script, ScriptBuf, Txid};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::model::ResolvedTransaction;
use crate::planner::{Bip329Record, Bip329Type};

/// Privacy posture of a [`BlockchainDataSource`] backend so UIs and CLIs can
/// warn users before leaking txids or addresses to third-party infrastructure.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum PrivacyTier {
    /// Own local Bitcoin Core / Electrs / Fulcrum on localhost or private LAN.
    SovereignLocal,
    /// Own node reached over Tor / encrypted private tunnel.
    SelfHostedTor,
    /// Public third-party indexer (e.g., public Esplora / mempool.space); leaks queried txids & addresses.
    PublicThirdParty,
    /// Fully offline (PSBT, raw transaction hex, or local BIP-329 files only).
    Offline,
}

/// Specific backend capability that may be unsupported by a data source.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum Capability {
    /// Lookup transactions by `Txid`.
    TxLookup,
    /// Resolve input prevouts inline without extra round-trips.
    InlinePrevouts,
    /// Check whether a specific outpoint has been spent and by which txid.
    OutspendLookup,
    /// Query transaction history for a script/address.
    AddressHistory,
    /// Query live mempool / unconfirmed transaction status.
    MempoolStatus,
    /// Fetch multiple transactions in a single batched RPC/HTTP call.
    BatchTxLookup,
    /// Fetch outspend status for all outputs of a transaction or a batch of outpoints.
    BatchOutspendLookup,
}

/// Capabilities advertised by a [`BlockchainDataSource`] backend.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DataSourceCapabilities {
    /// Can fetch transactions by `Txid`.
    pub tx_lookup: bool,
    /// Returns inline input prevouts in a single call (Core v24+ verbosity=2 or Esplora).
    pub inline_prevouts: bool,
    /// Can look up whether an outpoint has been spent and by which txid (Electrs / Fulcrum / Esplora).
    pub outspend_lookup: bool,
    /// Can query transaction history for a script/address (Electrs / Fulcrum / Esplora).
    pub address_history: bool,
    /// Can query live mempool / unconfirmed status.
    pub mempool_status: bool,
    /// Supports native batched transaction lookups.
    pub batch_tx_lookup: bool,
    /// Supports native per-transaction or batched outspend lookups.
    pub batch_outspend_lookup: bool,
}

/// Outspend status of a specific transaction output.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum OutspendStatus {
    /// Output is currently unspent in the UTXO set.
    Unspent,
    /// Output was spent by `txid` at input index `vin`.
    Spent {
        /// Spending transaction ID.
        txid: Txid,
        /// Input index within the spending transaction.
        vin: u32,
        /// Confirmation block height if confirmed.
        block_height: Option<u32>,
    },
}

/// One bounded page of transaction history touching a `scriptPubKey`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScriptHistoryPage {
    /// Transaction IDs returned in this page.
    pub txids: Vec<Txid>,
    /// Opaque pagination cursor for fetching the next page, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<String>,
    /// `true` when additional transactions exist beyond `limit`.
    pub truncated: bool,
}

/// Structured errors returned by data source implementations.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum BlockchainError {
    /// Requested transaction or outpoint was not found on the backend.
    #[error("not found: {0}")]
    NotFound(String),
    /// Backend does not support this operation (e.g., Core RPC without Electrs for forward outspend).
    #[error("unsupported capability ({capability:?}): {detail}")]
    UnsupportedCapability {
        /// Missing capability identifier.
        capability: Capability,
        /// Human-readable guidance on which backend provides it.
        detail: &'static str,
    },
    /// Authentication or authorization failed (e.g., wrong RPC cookie/credentials).
    #[error("authentication failed: {0}")]
    AuthFailed(String),
    /// Network, RPC, or protocol transport error.
    #[error("transport error: {0}")]
    Transport(String),
    /// Backend returned malformed data.
    #[error("decode error: {0}")]
    Decode(String),
    /// Backend rate-limited the caller.
    #[error("rate limited: {message}")]
    RateLimited {
        /// Backend error message.
        message: String,
        /// Optional retry backoff suggested by `Retry-After` (milliseconds).
        retry_after_ms: Option<u64>,
    },
    /// Caller cancelled the in-flight request.
    #[error("request cancelled")]
    Cancelled,
}

/// Marker supertrait that requires `Send + Sync` on native multi-threaded targets
/// while allowing `!Send`/`!Sync` JS types (e.g., `web_sys`) on `wasm32`.
#[cfg(not(target_arch = "wasm32"))]
pub trait MaybeSendSync: Send + Sync {}

#[cfg(not(target_arch = "wasm32"))]
impl<T: Send + Sync + ?Sized> MaybeSendSync for T {}

/// Marker supertrait allowing single-threaded `!Send` backends on `wasm32`.
#[cfg(target_arch = "wasm32")]
pub trait MaybeSendSync {}

#[cfg(target_arch = "wasm32")]
impl<T: ?Sized> MaybeSendSync for T {}

/// Swappable async blockchain data source trait.
///
/// Uses `?Send` and drops the `Send + Sync` supertrait on `wasm32` so browser
/// fetch backends can implement the exact same trait as native Tokio backends.
#[cfg_attr(target_arch = "wasm32", async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait)]
pub trait BlockchainDataSource: MaybeSendSync {
    /// Human-readable backend identifier (e.g., `"bitcoin-core-rpc"`, `"electrs"`, `"esplora"`).
    fn backend_name(&self) -> &'static str;

    /// Bitcoin network this backend serves (`Bitcoin`, `Signet`, `Testnet`, `Regtest`).
    fn network(&self) -> Network;

    /// Privacy tier advertised by this backend so callers can surface clear warnings.
    fn privacy_tier(&self) -> PrivacyTier;

    /// Declare which operations this backend supports so callers and UIs can adapt gracefully.
    fn capabilities(&self) -> DataSourceCapabilities;

    /// Fetch a fully resolved transaction (including prevouts & confirmation status when available).
    async fn get_resolved_transaction(
        &self,
        txid: &Txid,
    ) -> Result<ResolvedTransaction, BlockchainError>;

    /// Fetch a batch of resolved transactions with per-txid results so one missing
    /// transaction does not abort the entire batch (backends override with batch RPC).
    async fn get_resolved_transactions_batch(
        &self,
        txids: &[Txid],
    ) -> Vec<(Txid, Result<ResolvedTransaction, BlockchainError>)> {
        let mut out = Vec::with_capacity(txids.len());
        for txid in txids {
            let res = self.get_resolved_transaction(txid).await;
            out.push((*txid, res));
        }
        out
    }

    /// Look up whether `outpoint` is spent (requires `capabilities().outspend_lookup`).
    async fn get_outspend(&self, _outpoint: &OutPoint) -> Result<OutspendStatus, BlockchainError> {
        Err(BlockchainError::UnsupportedCapability {
            capability: Capability::OutspendLookup,
            detail: "outspend_lookup requires Electrs, Fulcrum, or Esplora",
        })
    }

    /// Look up outspend status for every output of `txid` in order (`vout = 0..n`).
    ///
    /// Optional `output_scripts` allows Electrum/Fulcrum backends to query scripthashes
    /// without re-fetching `txid`, while Esplora backends use `/tx/{txid}/outspends` directly.
    async fn get_tx_outspends(
        &self,
        _txid: &Txid,
        _output_scripts: Option<&[ScriptBuf]>,
    ) -> Result<Vec<OutspendStatus>, BlockchainError> {
        Err(BlockchainError::UnsupportedCapability {
            capability: Capability::BatchOutspendLookup,
            detail: "get_tx_outspends requires Electrs, Fulcrum, or Esplora",
        })
    }

    /// Look up outspend status for a batch of outpoints with per-outpoint results.
    async fn get_outspends_batch(
        &self,
        outpoints: &[OutPoint],
    ) -> Vec<(OutPoint, Result<OutspendStatus, BlockchainError>)> {
        let mut out = Vec::with_capacity(outpoints.len());
        for op in outpoints {
            let res = self.get_outspend(op).await;
            out.push((*op, res));
        }
        out
    }

    /// Look up bounded transaction history touching `script_pubkey` (requires `capabilities().address_history`).
    async fn get_script_history(
        &self,
        _script_pubkey: &Script,
        _limit: usize,
        _cursor: Option<&str>,
    ) -> Result<ScriptHistoryPage, BlockchainError> {
        Err(BlockchainError::UnsupportedCapability {
            capability: Capability::AddressHistory,
            detail: "address_history requires Electrs, Fulcrum, or Esplora",
        })
    }

    /// Return the current best chain tip height, if reachable.
    async fn get_tip_height(&self) -> Result<u32, BlockchainError>;
}

/// Normalize a Bitcoin address for case-consistent map keys:
/// trims whitespace, lowercases bech32/bech32m (`bc1`, `tb1`, `bcrt1`),
/// and preserves exact case for Base58Check addresses.
#[must_use]
pub fn normalize_address_key(addr: &str) -> String {
    let trimmed = addr.trim();
    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("bc1") || lower.starts_with("tb1") || lower.starts_with("bcrt1") {
        lower
    } else {
        trimmed.to_string()
    }
}

/// Optional local label lookup interface (never sends personal labels over the network).
pub trait LabelProvider: MaybeSendSync {
    /// Look up a user-provided label for a transaction ID.
    fn label_for_tx(&self, txid: &Txid) -> Option<&str>;

    /// Look up a user-provided label for a specific output (`txid:vout`).
    fn label_for_outpoint(&self, outpoint: &OutPoint) -> Option<&str>;

    /// Look up a user-provided label for a specific transaction input (`txid:vin`).
    fn label_for_input(&self, _txid: &Txid, _vin: u32) -> Option<&str> {
        None
    }

    /// Look up a user-provided label for an address string.
    fn label_for_address(&self, address: &str) -> Option<&str>;
}

/// In-memory [`LabelProvider`] backed by parsed BIP-329 records.
#[derive(Debug, Clone, Default)]
pub struct Bip329LabelStore {
    txs: BTreeMap<Txid, String>,
    outputs: BTreeMap<OutPoint, String>,
    inputs: BTreeMap<(Txid, u32), String>,
    addresses: BTreeMap<String, String>,
}

impl Bip329LabelStore {
    /// Build a label store from parsed [`Bip329Record`]s.
    #[must_use]
    pub fn from_records(records: &[Bip329Record]) -> Self {
        let mut store = Self::default();
        for rec in records {
            let Some(ref label) = rec.label else {
                continue;
            };
            match rec.record_type {
                Bip329Type::Tx => {
                    if let Ok(txid) = Txid::from_str(rec.reference.trim()) {
                        store.txs.insert(txid, label.clone());
                    }
                }
                Bip329Type::Output => {
                    if let Ok(op) = OutPoint::from_str(rec.reference.trim()) {
                        store.outputs.insert(op, label.clone());
                    }
                }
                Bip329Type::Input => {
                    if let Ok(op) = OutPoint::from_str(rec.reference.trim()) {
                        store.inputs.insert((op.txid, op.vout), label.clone());
                    }
                }
                Bip329Type::Addr => {
                    store
                        .addresses
                        .insert(normalize_address_key(&rec.reference), label.clone());
                }
                _ => {}
            }
        }
        store
    }
}

impl LabelProvider for Bip329LabelStore {
    fn label_for_tx(&self, txid: &Txid) -> Option<&str> {
        self.txs.get(txid).map(String::as_str)
    }

    fn label_for_outpoint(&self, outpoint: &OutPoint) -> Option<&str> {
        self.outputs.get(outpoint).map(String::as_str)
    }

    fn label_for_input(&self, txid: &Txid, vin: u32) -> Option<&str> {
        self.inputs.get(&(*txid, vin)).map(String::as_str)
    }

    fn label_for_address(&self, address: &str) -> Option<&str> {
        let key = normalize_address_key(address);
        self.addresses.get(&key).map(String::as_str)
    }
}
