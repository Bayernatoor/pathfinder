//! Core data types for resolved Bitcoin transactions, privacy findings,
//! wallet fingerprinting, change analysis, and structured audit reports.

use std::collections::BTreeMap;

use bitcoin::{
    BlockHash, Network, OutPoint, Script, ScriptBuf, Sequence, Transaction, TxOut, Txid,
};
use serde::{Deserialize, Serialize};

/// Current JSON schema version emitted on [`AuditReport`] and `ConsolidationPlan`.
pub const SCHEMA_VERSION: u32 = 1;

/// Canonical script classification used by heuristics, fingerprinting, and
/// transaction metadata summaries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum ScriptClass {
    /// Pay-to-Public-Key (`<pubkey> OP_CHECKSIG`).
    P2pk,
    /// Legacy Pay-to-Public-Key-Hash (`1...`).
    P2pkh,
    /// Pay-to-Script-Hash (`3...`, including wrapped SegWit and legacy multisig).
    P2sh,
    /// Native SegWit v0 Pay-to-Witness-Public-Key-Hash (`bc1q...`, 20-byte program).
    P2wpkh,
    /// Native SegWit v0 Pay-to-Witness-Script-Hash (`bc1q...`, 32-byte program).
    P2wsh,
    /// SegWit v1 Taproot (`bc1p...`, 32-byte x-only key).
    P2tr,
    /// BIP-433 Pay-to-Anchor (`OP_1 OP_PUSHBYTES_2 0x4e73`).
    P2a,
    /// Provably unspendable `OP_RETURN` (or `OP_FALSE OP_RETURN`) data carrier.
    OpReturn,
    /// Bare `OP_CHECKMULTISIG` script.
    BareMultisig,
    /// Any other recognized or future witness/non-standard script.
    Unknown,
}

impl ScriptClass {
    /// Classify a Bitcoin `scriptPubKey`.
    #[must_use]
    pub fn classify(script: &Script) -> Self {
        if is_p2a_script(script) {
            Self::P2a
        } else if is_op_return_script(script) {
            Self::OpReturn
        } else if script.is_p2wpkh() {
            Self::P2wpkh
        } else if script.is_p2wsh() {
            Self::P2wsh
        } else if script.is_p2tr() {
            Self::P2tr
        } else if script.is_p2pkh() {
            Self::P2pkh
        } else if script.is_p2sh() {
            Self::P2sh
        } else if script.is_p2pk() {
            Self::P2pk
        } else if script.is_multisig() {
            Self::BareMultisig
        } else {
            Self::Unknown
        }
    }

    /// Whether this script class represents a spendable payment output
    /// (excluding unspendable `OP_RETURN` and ephemeral `P2A` anchors).
    #[must_use]
    pub const fn is_payment_like(self) -> bool {
        !matches!(self, Self::OpReturn | Self::P2a)
    }

    /// Short uppercase label for reports and tables.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::P2pk => "P2PK",
            Self::P2pkh => "P2PKH",
            Self::P2sh => "P2SH",
            Self::P2wpkh => "P2WPKH",
            Self::P2wsh => "P2WSH",
            Self::P2tr => "P2TR",
            Self::P2a => "P2A",
            Self::OpReturn => "OP_RETURN",
            Self::BareMultisig => "Bare Multisig",
            Self::Unknown => "Unknown",
        }
    }

    /// Canonical `snake_case` wire name matching serde serialization.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::P2pk => "p2pk",
            Self::P2pkh => "p2pkh",
            Self::P2sh => "p2sh",
            Self::P2wpkh => "p2wpkh",
            Self::P2wsh => "p2wsh",
            Self::P2tr => "p2tr",
            Self::P2a => "p2a",
            Self::OpReturn => "op_return",
            Self::BareMultisig => "bare_multisig",
            Self::Unknown => "unknown",
        }
    }
}

/// Returns `true` if `script` is the canonical BIP-433 Pay-to-Anchor (`OP_1 0x02 0x4e73`).
#[must_use]
pub fn is_p2a_script(script: &Script) -> bool {
    script.as_bytes() == [0x51, 0x02, 0x4e, 0x73]
}

/// Returns `true` if `script` is a provably unspendable `OP_RETURN` or `OP_FALSE OP_RETURN` output.
#[must_use]
pub fn is_op_return_script(script: &Script) -> bool {
    if script.is_op_return() {
        return true;
    }
    let bytes = script.as_bytes();
    bytes.len() >= 2 && bytes[0] == 0x00 && bytes[1] == 0x6a
}

/// Lifecycle status of a transaction being audited.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
#[non_exhaustive]
pub enum TxStatus {
    /// Unsigned or partially-signed BIP-174 (v0) PSBT audited offline before broadcast.
    UnsignedPsbt,
    /// Broadcast transaction sitting in the mempool.
    Mempool {
        /// Optional UNIX timestamp (seconds) when first seen.
        first_seen: Option<u64>,
    },
    /// Confirmed transaction mined into a block.
    Confirmed {
        /// Block height containing this transaction.
        block_height: u32,
        /// Block header UNIX timestamp (seconds).
        block_time: u64,
        /// Optional confirmation count at time of lookup.
        confirmations: Option<u32>,
        /// Optional block hash for reorg-safe caching and verification.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        block_hash: Option<BlockHash>,
    },
}

/// One transaction input paired with its resolved previous output (`TxOut`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedInput {
    /// Input outpoint (`txid:vout`).
    pub outpoint: OutPoint,
    /// Input `nSequence` value.
    pub sequence: Sequence,
    /// Number of witness stack items (0 for legacy inputs or unsigned PSBTs).
    pub witness_items: usize,
    /// Total serialized witness byte length.
    pub witness_bytes: usize,
    /// Serialized `scriptSig` byte length.
    pub script_sig_len: usize,
    /// Resolved previous output (value + `scriptPubKey`). `None` only for coinbase or missing data.
    pub prevout: Option<TxOut>,
    /// Optional number of outputs on the parent transaction that created this UTXO
    /// (used to flag dust-spray surveillance inputs).
    pub parent_output_count: Option<usize>,
}

impl ResolvedInput {
    /// Return the resolved input value in satoshis, if known.
    #[must_use]
    pub fn value_sats(&self) -> Option<u64> {
        self.prevout.as_ref().map(|p| p.value.to_sat())
    }

    /// Return the classified script type of the resolved `prevout`, if known.
    #[must_use]
    pub fn script_class(&self) -> Option<ScriptClass> {
        self.prevout
            .as_ref()
            .map(|p| ScriptClass::classify(p.script_pubkey.as_script()))
    }
}

/// A Bitcoin transaction with resolved input prevouts and lifecycle metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedTransaction {
    /// Transaction ID (`txid`).
    pub txid: Txid,
    /// Underlying consensus transaction.
    pub tx: Transaction,
    /// Inputs aligned 1-to-1 with `tx.input`.
    pub inputs: Vec<ResolvedInput>,
    /// Lifecycle status (PSBT, mempool, or confirmed).
    pub status: TxStatus,
    /// Bitcoin network (used for display/context).
    pub network: Network,
}

impl ResolvedTransaction {
    /// Build a `ResolvedTransaction` from a `bitcoin::Transaction` and aligned prevouts.
    #[must_use]
    pub fn from_tx_and_prevouts(
        tx: Transaction,
        prevouts: Vec<Option<TxOut>>,
        status: TxStatus,
        network: Network,
    ) -> Self {
        let txid = tx.compute_txid();
        let inputs = tx
            .input
            .iter()
            .enumerate()
            .map(|(idx, txin)| {
                let prevout = prevouts.get(idx).cloned().flatten();
                let witness_bytes: usize = txin.witness.iter().map(<[u8]>::len).sum();
                ResolvedInput {
                    outpoint: txin.previous_output,
                    sequence: txin.sequence,
                    witness_items: txin.witness.len(),
                    witness_bytes,
                    script_sig_len: txin.script_sig.len(),
                    prevout,
                    parent_output_count: None,
                }
            })
            .collect();
        Self {
            txid,
            tx,
            inputs,
            status,
            network,
        }
    }

    /// Returns `true` if this is a coinbase transaction.
    #[must_use]
    pub fn is_coinbase(&self) -> bool {
        self.tx.is_coinbase()
    }

    /// Returns `true` if every non-coinbase input has a resolved `prevout`
    /// and `self.inputs` stays aligned 1-to-1 with `self.tx.input`.
    #[must_use]
    pub fn has_all_prevouts(&self) -> bool {
        !self.is_coinbase()
            && !self.inputs.is_empty()
            && self.inputs.len() == self.tx.input.len()
            && self.inputs.iter().all(|i| i.prevout.is_some())
    }

    /// Sum of resolved input values in satoshis (checked against overflow).
    #[must_use]
    pub fn total_input_sats(&self) -> Option<u64> {
        if !self.has_all_prevouts() {
            return None;
        }
        self.inputs
            .iter()
            .try_fold(0u64, |acc, i| acc.checked_add(i.value_sats()?))
    }

    /// Sum of output values in satoshis (checked against overflow).
    #[must_use]
    pub fn total_output_sats(&self) -> Option<u64> {
        self.tx
            .output
            .iter()
            .try_fold(0u64, |acc, o| acc.checked_add(o.value.to_sat()))
    }

    /// Implied miner fee in satoshis (`sum(inputs) - sum(outputs)`), if inputs are resolved
    /// and cover outputs.
    #[must_use]
    pub fn fee_sats(&self) -> Option<u64> {
        let total_in = self.total_input_sats()?;
        let total_out = self.total_output_sats()?;
        total_in.checked_sub(total_out)
    }

    /// Output `scriptPubKey` slice helper.
    #[must_use]
    pub fn output_scripts(&self) -> Vec<&ScriptBuf> {
        self.tx.output.iter().map(|o| &o.script_pubkey).collect()
    }
}

/// Stable identifier for every privacy heuristic implemented in `pathfinder-core`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum HeuristicId {
    /// #1 Common-Input-Ownership Heuristic (CIOH).
    CommonInputOwnership,
    /// #2 Direct address / scriptPubKey reuse across inputs or outputs.
    AddressReuse,
    /// #3 Script-type mismatch identifying likely change output.
    ScriptTypeMismatch,
    /// #4 Round payment amount vs. non-round change output.
    RoundPaymentAmount,
    /// #5 Unnecessary input / optimal change heuristic.
    UnnecessaryInput,
    /// #6 BIP-69 lexicographical ordering vs. positional output ordering.
    OutputOrdering,
    /// #7 `nLockTime` & anti-fee-sniping wallet fingerprint.
    LocktimeFingerprint,
    /// #8 BIP-125 RBF & `nSequence` signaling fingerprint.
    RbfSequenceFingerprint,
    /// #9 Witness structure, Low-R grinding, sighash flags, Taproot path, or multisig fingerprint.
    WitnessFingerprint,
    /// #10 Equal-output CoinJoin collaborative transaction detector.
    EqualOutputCoinJoin,
    /// #11 Stonewall / pseudo-CoinJoin pattern detector.
    StonewallPattern,
    /// #12 Payjoin (BIP-78 / BIP-77) candidate detector.
    PayjoinCandidate,
    /// #13 Dust attack or surveillance spray detector.
    DustSurveillance,
    /// #14 Protocol & Layer-2 footprints (`OP_RETURN`, Anchors, BOLT #3, Runes postage).
    ProtocolFootprint,
    /// PSBT-only BIP-32 derivation path / master key fingerprint consistency.
    PsbtDerivationLink,
    /// PSBT pre-flight safety alert (e.g., missing `non_witness_utxo`, risky sighash, extreme fee).
    PsbtSafety,
}

impl HeuristicId {
    /// Canonical `snake_case` wire name matching serde serialization.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CommonInputOwnership => "common_input_ownership",
            Self::AddressReuse => "address_reuse",
            Self::ScriptTypeMismatch => "script_type_mismatch",
            Self::RoundPaymentAmount => "round_payment_amount",
            Self::UnnecessaryInput => "unnecessary_input",
            Self::OutputOrdering => "output_ordering",
            Self::LocktimeFingerprint => "locktime_fingerprint",
            Self::RbfSequenceFingerprint => "rbf_sequence_fingerprint",
            Self::WitnessFingerprint => "witness_fingerprint",
            Self::EqualOutputCoinJoin => "equal_output_coin_join",
            Self::StonewallPattern => "stonewall_pattern",
            Self::PayjoinCandidate => "payjoin_candidate",
            Self::DustSurveillance => "dust_surveillance",
            Self::ProtocolFootprint => "protocol_footprint",
            Self::PsbtDerivationLink => "psbt_derivation_link",
            Self::PsbtSafety => "psbt_safety",
        }
    }
}

/// High-level semantic category of a heuristic finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum FindingCategory {
    /// Leaks which output is likely wallet change.
    ChangeLeak,
    /// Links multiple inputs or outputs to a common owner or wallet cluster.
    ClusterLink,
    /// Reveals wallet software, signing stack, or script policy characteristics.
    WalletFingerprint,
    /// Flags active surveillance or pre-broadcast signing safety risks.
    SurveillanceRisk,
    /// Identifies collaborative or ambiguity-inducing privacy structures.
    PrivacyPreserving,
}

impl FindingCategory {
    /// Canonical `snake_case` wire name matching serde serialization.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ChangeLeak => "change_leak",
            Self::ClusterLink => "cluster_link",
            Self::WalletFingerprint => "wallet_fingerprint",
            Self::SurveillanceRisk => "surveillance_risk",
            Self::PrivacyPreserving => "privacy_preserving",
        }
    }
}

/// Explicit, falsifiable confidence level (never an opaque numeric score).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum Confidence {
    /// Informational observation only.
    Informational,
    /// Weak heuristic signal with broad false-positive conditions.
    Low,
    /// Moderate signal that strengthens when corroborated.
    Medium,
    /// Strong structural evidence with narrow caveats.
    High,
    /// Cryptographically or mathematically certain on-chain fact (e.g., exact script reuse).
    Deterministic,
}

impl Confidence {
    /// Canonical `snake_case` wire name matching serde serialization.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Informational => "informational",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Deterministic => "deterministic",
        }
    }
}

/// One transparent piece of evidence emitted by the heuristics engine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeuristicFinding {
    /// Stable heuristic identifier.
    pub id: HeuristicId,
    /// Semantic finding category.
    pub category: FindingCategory,
    /// Confidence level after applying conflict resolution rules.
    pub confidence: Confidence,
    /// Zero-based indices of transaction inputs referenced by this finding.
    pub affected_inputs: Vec<usize>,
    /// Zero-based indices of transaction outputs referenced by this finding.
    pub affected_outputs: Vec<usize>,
    /// Short plain-English headline.
    pub headline: String,
    /// Detailed explanation of why an analyst or wallet owner cares.
    pub explanation: String,
    /// Explicit false-positive conditions and caveats.
    pub caveats: Vec<String>,
    /// Optional actionable fix (populated especially for pre-broadcast PSBTs).
    pub mitigation: Option<String>,
}

/// One candidate change output ranked by the conflict-aware change aggregator.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChangeCandidate {
    /// Zero-based output index.
    pub output_index: usize,
    /// Output value in satoshis.
    pub value_sats: u64,
    /// Confidence that this output is change.
    pub confidence: Confidence,
    /// Supporting heuristic IDs pointing to this output.
    pub supporting_signals: Vec<HeuristicId>,
}

/// Conflict-aware summary of change-output detection from the blind-adversary view.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChangeAssessment {
    /// Ranked candidate change outputs (empty for single-output sweeps, coinbases, or CoinJoins).
    pub candidates: Vec<ChangeCandidate>,
    /// `true` when different heuristics point to different outputs as change.
    pub has_conflicting_signals: bool,
    /// `true` when strict BIP-69 sorting suppressed positional output-order heuristics.
    pub bip69_suppressed_ordering: bool,
    /// `true` when CoinJoin / Stonewall / Payjoin / `SIGHASH_ANYONECANPAY` weakened single-owner assumptions.
    pub cioh_broken_or_uncertain: bool,
    /// Plain-English summary of the change analysis.
    pub summary: String,
}

/// Structural wallet fingerprint traits extracted from transaction metadata.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WalletFingerprint {
    /// Transaction version (`nVersion`).
    pub tx_version: i32,
    /// Raw `nLockTime` consensus value.
    pub locktime: u32,
    /// `true` if `nLockTime` matches anti-fee-sniping patterns (recent block height).
    pub anti_fee_sniping: bool,
    /// `true` if any input signals BIP-125 opt-in RBF (`nSequence < 0xFFFFFFFE`).
    pub signals_rbf: bool,
    /// `true` if inputs and outputs are strictly BIP-69 lexicographically sorted.
    pub bip69_sorted: bool,
    /// `Some(true)` if >= 4 ECDSA signatures all exhibit Low-R (`r_len <= 32`);
    /// `Some(false)` if any ECDSA signature has a 33-byte high-R value; `None` if inconclusive.
    pub low_r_grinding: Option<bool>,
    /// Detected script classes across resolved inputs.
    pub input_script_types: Vec<ScriptClass>,
    /// Detected script classes across outputs.
    pub output_script_types: Vec<ScriptClass>,
    /// Human-readable structural notes (e.g. `"Bitcoin Core / Sparrow style anti-fee-sniping"`).
    pub traits: Vec<String>,
}

/// Quantitative transaction summary metrics for display & export.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TxPrivacyMetrics {
    /// Number of inputs.
    pub input_count: usize,
    /// Number of outputs.
    pub output_count: usize,
    /// Virtual size in vBytes (signed-size estimate for unsigned PSBTs when `is_estimated_size` is true).
    pub vsize: u64,
    /// Total weight in weight units (WU).
    pub weight_wu: u64,
    /// `true` when `vsize`, `weight_wu`, and `fee_rate_sat_vb` are estimated for an unsigned PSBT.
    #[serde(default)]
    pub is_estimated_size: bool,
    /// Total resolved input value in satoshis, if all prevouts were available.
    pub total_input_sats: Option<u64>,
    /// Total output value in satoshis.
    pub total_output_sats: u64,
    /// Implied miner fee in satoshis, if resolved.
    pub fee_sats: Option<u64>,
    /// Effective fee rate in sat/vB, if resolved.
    pub fee_rate_sat_vb: Option<f64>,
    /// Output script-type histogram (`label -> count`).
    pub output_script_histogram: BTreeMap<String, usize>,
}

/// Top-level plain-English privacy posture classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum VerdictLevel {
    /// Collaborative or ambiguous transaction structure (e.g., CoinJoin, Stonewall, Payjoin).
    StrongAmbiguity,
    /// Ordinary transaction with limited deterministic leaks or conflicting heuristics.
    ModerateExposure,
    /// Clear change leak, common-input clustering, or surveillance risk detected.
    ElevatedExposure,
    /// Direct deterministic leak such as address reuse, active dust spray, or critical PSBT hazard.
    HighExposure,
    /// Coinbase or insufficient prevout data to evaluate full privacy posture.
    Incomplete,
}

impl VerdictLevel {
    /// Canonical `snake_case` wire name matching serde serialization.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::StrongAmbiguity => "strong_ambiguity",
            Self::ModerateExposure => "moderate_exposure",
            Self::ElevatedExposure => "elevated_exposure",
            Self::HighExposure => "high_exposure",
            Self::Incomplete => "incomplete",
        }
    }
}

/// Layer-1 plain-English summary of what an outside observer can infer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditVerdict {
    /// Coarse verdict classification.
    pub level: VerdictLevel,
    /// Short title summarizing the transaction posture.
    pub headline: String,
    /// Plain-English explanation of what an adversary sees.
    pub adversary_narrative: String,
    /// Highest-impact takeaways (at most 4 bullet strings, ordered by severity).
    pub key_takeaways: Vec<String>,
}

/// Perspective from which an [`AuditReport`] was produced.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum AuditPerspective {
    /// Blind on-chain adversary seeing only public transaction bytes and prevouts.
    #[default]
    BlindAdversary,
    /// Pre-broadcast PSBT audit combining blind-adversary analysis with local PSBT metadata.
    PreBroadcastPsbt,
}

/// Pre-extracted witness/script hints parsed from PSBT input fields before finalization.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PsbtWitnessHints {
    /// DER-encoded ECDSA signature R-lengths observed in PSBT `partial_sigs` / `final_script_witness`.
    pub ecdsa_r_lens: Vec<u8>,
    /// Inputs whose PSBT fields reveal an M-of-N multisig (`OP_CHECKMULTISIG` or `OP_CHECKSIGADD`).
    pub multisig_inputs: Vec<usize>,
    /// Inputs whose PSBT fields indicate a Taproot script-path spend.
    pub taproot_scriptpath_inputs: Vec<usize>,
    /// Inputs whose PSBT fields indicate a Taproot key-path spend.
    pub taproot_keypath_inputs: Vec<usize>,
    /// Inputs explicitly requesting or carrying `SIGHASH_ANYONECANPAY`.
    pub anyonecanpay_inputs: Vec<usize>,
}

/// Wallet-owned change output identified from local PSBT metadata (kept distinct from
/// blind-adversary [`ChangeAssessment`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PsbtChangeHint {
    /// Zero-based output index.
    pub output_index: usize,
    /// `true` only when the PSBT's public key / script cryptographically matches `output.script_pubkey`.
    pub verified_script_match: bool,
    /// Human-readable explanation of how this change output was identified.
    pub reason: String,
}

/// Optional contextual hints supplied to [`crate::audit_transaction_with_options`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct AuditOptions {
    /// Optional current chain tip height (used to evaluate mempool/PSBT anti-fee-sniping `nLockTime`).
    pub tip_height: Option<u32>,
    /// Optional signed-transaction estimated virtual size (vBytes), used for unsigned PSBTs.
    pub estimated_signed_vsize: Option<u64>,
    /// Optional signed-transaction estimated weight (WU), used for unsigned PSBTs.
    pub estimated_signed_weight_wu: Option<u64>,
    /// Optional pre-parsed witness/script hints extracted from PSBT fields.
    pub psbt_witness_hints: Option<PsbtWitnessHints>,
    /// Optional wallet-owned change outputs identified from local PSBT metadata.
    pub psbt_change_outputs: Vec<PsbtChangeHint>,
    /// Extra findings from pre-broadcast PSBT inspection (derivation consistency, safety alerts).
    pub extra_findings: Vec<HeuristicFinding>,
    /// Perspective tag for the resulting report.
    pub perspective: AuditPerspective,
}

/// Complete three-layer transaction privacy audit report.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AuditReport {
    /// JSON schema version (`SCHEMA_VERSION`).
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,
    /// Perspective from which this report was generated.
    #[serde(default)]
    pub perspective: AuditPerspective,
    /// Audited transaction ID.
    pub txid: Txid,
    /// Transaction lifecycle status.
    pub status: TxStatus,
    /// Layer 1: plain-English adversary verdict.
    pub summary: AuditVerdict,
    /// Layer 2: transparent heuristic findings with explicit caveats.
    pub findings: Vec<HeuristicFinding>,
    /// Conflict-aware change-output assessment (blind-adversary on-chain view).
    pub change_analysis: ChangeAssessment,
    /// Wallet-known change outputs from local PSBT metadata (populated only for PSBT audits;
    /// kept separate from blind-adversary `change_analysis`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub psbt_ground_truth_change: Vec<PsbtChangeHint>,
    /// Structural wallet fingerprinting observations.
    pub wallet_fingerprint: WalletFingerprint,
    /// Layer 3: exact Boltzmann entropy & linkability matrix (or explicit cutoff reason).
    pub boltzmann: crate::boltzmann::BoltzmannOutcome,
    /// Quantitative transaction metrics.
    pub metadata: TxPrivacyMetrics,
}

const fn default_schema_version() -> u32 {
    SCHEMA_VERSION
}
