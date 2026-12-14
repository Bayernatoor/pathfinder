//! Local BIP-329 UTXO label parser, Privacy Island Graph (Union-Find),
//! and What-If Consolidation Simulator.
//!
//! Operates strictly locally with zero network calls so personal wallet labels
//! and UTXO inventories never leave the user's browser or sovereign node.

use std::collections::{BTreeMap, BTreeSet};
use std::str::FromStr;

use bitcoin::absolute::LockTime;
use bitcoin::hashes::Hash;
use bitcoin::transaction::Version;
use bitcoin::{
    Amount, Network, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, WPubkeyHash, Witness,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::boltzmann::BoltzmannConfig;
use crate::model::{AuditOptions, AuditReport, SCHEMA_VERSION, ScriptClass, TxStatus};
use crate::source::normalize_address_key;

/// Errors when parsing BIP-329 JSONL label files or simulating a consolidation.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum PlannerError {
    /// A non-empty line in a BIP-329 JSONL file was malformed JSON.
    #[error("invalid BIP-329 JSONL at line {line}: {message}")]
    InvalidBip329Line {
        /// 1-based line number.
        line: usize,
        /// Underlying JSON parse error.
        message: String,
    },
    /// Selected consolidation outpoints list was empty.
    #[error("at least one UTXO must be selected to simulate consolidation")]
    EmptySelection,
    /// Selected outpoint was not present in the provided UTXO inventory.
    #[error("selected outpoint {0} not found in UTXO inventory")]
    UnknownOutpoint(OutPoint),
    /// Fee rate must be finite and non-negative.
    #[error("fee rates must be finite and non-negative")]
    InvalidFeeRate,
    /// Unspendable script class (such as `OP_RETURN`) cannot be consolidated or used as destination.
    #[error("unsupported script class for consolidation: {0:?}")]
    UnsupportedScriptClass(ScriptClass),
}

/// Supported BIP-329 record types (`type` field).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
#[non_exhaustive]
pub enum Bip329Type {
    /// Transaction record (`txid`).
    Tx,
    /// Address record (`address`).
    Addr,
    /// Public key record (`pubkey`).
    Pubkey,
    /// Input outpoint record (`txid:vout`).
    Input,
    /// Output outpoint record (`txid:vout`).
    Output,
    /// Extended public key record (`xpub`).
    Xpub,
}

/// Single BIP-329 JSONL wallet label record with lossless round-trip preservation
/// of standard optional fields (`height`, `time`, `fee`, `value`, `rate`, `keypath`)
/// and any wallet-specific extension fields in `extra`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Bip329Record {
    /// Record type (`tx`, `addr`, `pubkey`, `input`, `output`, `xpub`).
    #[serde(rename = "type")]
    pub record_type: Bip329Type,
    /// Reference string (`txid`, `txid:vout`, address, etc.).
    #[serde(rename = "ref")]
    pub reference: String,
    /// Optional human-readable label.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    /// Optional origin descriptor fingerprint/path (BIP-329 `origin`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin: Option<String>,
    /// Optional spendable flag (used on `output` records by Sparrow/Core).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spendable: Option<bool>,
    /// Optional confirmation block height (BIP-329 `height`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub height: Option<u32>,
    /// Optional ISO-8601 timestamp (BIP-329 `time`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub time: Option<String>,
    /// Optional transaction fee in satoshis (BIP-329 `fee`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fee: Option<u64>,
    /// Optional signed transaction/output value in satoshis (BIP-329 `value`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<i64>,
    /// Optional fiat exchange-rate map (BIP-329 `rate`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rate: Option<serde_json::Value>,
    /// Optional BIP-32 derivation keypath (BIP-329 `keypath`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keypath: Option<String>,
    /// Any additional wallet-specific extension fields preserved losslessly on round-trip.
    #[serde(flatten, default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extra: BTreeMap<String, serde_json::Value>,
}

/// Parse a BIP-329 JSONL document (strips optional UTF-8 BOM and ignores blank lines).
pub fn parse_bip329_jsonl(input: &str) -> Result<Vec<Bip329Record>, PlannerError> {
    let clean = input.strip_prefix('\u{FEFF}').unwrap_or(input);
    let mut records = Vec::new();
    for (idx, line) in clean.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let rec: Bip329Record =
            serde_json::from_str(trimmed).map_err(|e| PlannerError::InvalidBip329Line {
                line: idx + 1,
                message: e.to_string(),
            })?;
        records.push(rec);
    }
    Ok(records)
}

/// Serialize BIP-329 records back to canonical newline-delimited JSONL.
pub fn to_bip329_jsonl(records: &[Bip329Record]) -> Result<String, serde_json::Error> {
    let mut out = String::new();
    for rec in records {
        out.push_str(&serde_json::to_string(rec)?);
        out.push('\n');
    }
    Ok(out)
}

/// One wallet UTXO available for privacy-island grouping and consolidation simulation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WalletUtxo {
    /// UTXO outpoint (`txid:vout`).
    pub outpoint: OutPoint,
    /// Value in satoshis.
    pub value_sats: u64,
    /// Script class (determines virtual byte cost of spending this input).
    pub script_class: ScriptClass,
    /// Optional address string (used to detect address-reuse islands).
    pub address: Option<String>,
    /// Optional human label (from BIP-329 `output`, `tx`, or `addr` record).
    pub label: Option<String>,
    /// Optional explicit risk/origin tags (e.g., `"kyc"`, `"non-kyc"`, `"exchange"`, `"p2p"`, `"mined"`, `"coinjoin"`).
    #[serde(default)]
    pub tags: Vec<String>,
    /// Whether the wallet marks this UTXO spendable (frozen dust UTXOs are `false`).
    #[serde(default = "default_true")]
    pub spendable: bool,
}

const fn default_true() -> bool {
    true
}

/// A connected component ("Privacy Island") of UTXOs already linked **on chain** by
/// reused `address` or shared non-CoinJoin parent `txid`.
///
/// Identical free-text labels (such as `"Postmix"` or `"Change"`) and outputs from
/// CoinJoin transactions are intentionally NOT merged into one on-chain island so
/// users are never misled into believing separate post-mix coins are safe to combine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrivacyIsland {
    /// Deterministic, permutation-invariant island index (`0..k`, sorted by minimum `OutPoint`).
    pub island_id: usize,
    /// Sorted outpoints belonging to this island.
    pub outpoints: Vec<OutPoint>,
    /// Total satoshis held in this island.
    pub total_sats: u64,
    /// Distinct non-empty labels present in this island.
    pub labels: Vec<String>,
    /// Distinct canonical risk/origin tags present in this island.
    pub tags: Vec<String>,
}

/// Explicit warning emitted when a simulated consolidation bridges incompatible
/// privacy origins (for example, `KYC` + `Non-KYC` or `CoinJoin` + `CoinJoin`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TagCrossing {
    /// First conflicting tag group.
    pub tag_a: String,
    /// Second conflicting tag group.
    pub tag_b: String,
    /// Plain-English explanation of the privacy leak.
    pub warning: String,
}

/// Configuration for the What-If UTXO Consolidation Simulator.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ConsolidationRequest {
    /// Outpoints selected to consolidate into a single output.
    pub selected_outpoints: Vec<OutPoint>,
    /// Current fee rate (sat/vB) at which the consolidation would be broadcast.
    pub target_fee_rate_sat_vb: f64,
    /// Expected future high-fee rate (sat/vB) to calculate future spend savings.
    pub future_fee_rate_sat_vb: f64,
    /// Destination output script class (defaults to `P2wpkh` or `P2tr`; `OpReturn` rejected).
    pub destination_script_class: ScriptClass,
    /// Bitcoin network.
    pub network: Network,
}

/// Output of the What-If Consolidation Simulator.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ConsolidationPlan {
    /// JSON schema version (`SCHEMA_VERSION`).
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,
    /// Number of UTXOs combined.
    pub input_count: usize,
    /// Total satoshis across selected inputs.
    pub total_input_sats: u64,
    /// Distinct existing on-chain privacy islands merged together by this consolidation.
    pub islands_merged: Vec<PrivacyIsland>,
    /// Conflicting origin/KYC/CoinJoin tag crossings caused by merging these UTXOs.
    pub tag_crossings: Vec<TagCrossing>,
    /// Warnings for frozen (`spendable == false`), dust (`<= 1,000` sats), economically
    /// unspendable inputs, or insolvent / sub-dust consolidated outputs.
    pub frozen_or_dust_warnings: Vec<String>,
    /// Estimated virtual size of the consolidation transaction (vB, exact BIP-141 WU/4 ceiling).
    pub consolidation_vbytes: u64,
    /// Estimated fee paid today at `target_fee_rate_sat_vb` (sats).
    pub consolidation_fee_sats: u64,
    /// Net output satoshis after consolidation fee (0 if fee exceeds input sum).
    pub consolidated_output_sats: u64,
    /// Estimated future fee saved by spending 1 consolidated UTXO instead of `N` inputs at
    /// `future_fee_rate_sat_vb`, capping each UTXO's avoided future spend cost at `min(value, spend_cost)`.
    pub net_future_savings_sats: i64,
    /// Full [`AuditReport`] run on the simulated consolidation transaction itself.
    pub simulated_audit: AuditReport,
}

const fn default_schema_version() -> u32 {
    SCHEMA_VERSION
}

/// Enrich a slice of [`WalletUtxo`]s with labels, spendable flags, and non-clobbering
/// inferred origin tags from parsed BIP-329 records across `output`, `tx`, and `addr` levels.
pub fn apply_bip329_records(utxos: &mut [WalletUtxo], records: &[Bip329Record]) {
    let mut output_labels: BTreeMap<OutPoint, (Option<&str>, Option<bool>)> = BTreeMap::new();
    let mut tx_labels: BTreeMap<String, &str> = BTreeMap::new();
    let mut addr_labels: BTreeMap<String, &str> = BTreeMap::new();

    for rec in records {
        match rec.record_type {
            Bip329Type::Output => {
                if let Ok(op) = OutPoint::from_str(rec.reference.trim()) {
                    let entry = output_labels.entry(op).or_insert((None, None));
                    if let Some(ref lbl) = rec.label {
                        entry.0 = Some(lbl.as_str());
                    }
                    if let Some(sp) = rec.spendable {
                        entry.1 = Some(sp);
                    }
                }
            }
            Bip329Type::Tx => {
                if let Some(ref lbl) = rec.label {
                    tx_labels.insert(rec.reference.trim().to_ascii_lowercase(), lbl.as_str());
                }
            }
            Bip329Type::Addr => {
                if let Some(ref lbl) = rec.label {
                    addr_labels.insert(normalize_address_key(&rec.reference), lbl.as_str());
                }
            }
            _ => {}
        }
    }

    for u in utxos.iter_mut() {
        let mut all_source_labels: Vec<&str> = Vec::new();
        if let Some((lbl_opt, spendable_opt)) = output_labels.get(&u.outpoint) {
            if let Some(lbl) = lbl_opt {
                u.label = Some((*lbl).to_string());
                all_source_labels.push(lbl);
            }
            if let Some(sp) = spendable_opt {
                u.spendable = *sp;
            }
        }

        let txid_str = u.outpoint.txid.to_string().to_ascii_lowercase();
        let tx_lbl = tx_labels.get(&txid_str).copied();
        let addr_lbl = u
            .address
            .as_ref()
            .and_then(|addr| addr_labels.get(&normalize_address_key(addr)).copied());

        if let Some(lbl) = tx_lbl {
            all_source_labels.push(lbl);
        }
        if let Some(lbl) = addr_lbl {
            all_source_labels.push(lbl);
        }

        if u.label.is_none() {
            if let Some(lbl) = tx_lbl {
                u.label = Some(lbl.to_string());
            } else if let Some(lbl) = addr_lbl {
                u.label = Some(lbl.to_string());
            }
        } else if let Some(ref existing) = u.label {
            // Also infer tags from any pre-existing label on the UTXO.
            for inferred in infer_origin_tags(existing) {
                push_unique_tag(&mut u.tags, inferred);
            }
        }

        // Non-clobbering tag inheritance across output + tx + addr levels!
        for lbl in all_source_labels {
            for inferred in infer_origin_tags(lbl) {
                push_unique_tag(&mut u.tags, inferred);
            }
        }
    }
}

fn push_unique_tag(tags: &mut Vec<String>, tag: &str) {
    let canon = canonicalize_tag(tag);
    if !canon.is_empty() && !tags.iter().any(|t| canonicalize_tag(t) == canon) {
        tags.push(canon);
    }
}

fn utxo_canonical_tags(u: &WalletUtxo) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    if let Some(ref l) = u.label {
        for inferred in infer_origin_tags(l) {
            out.insert(inferred.to_string());
        }
    }
    for tag in &u.tags {
        let canon = canonicalize_tag(tag);
        if !canon.is_empty() {
            out.insert(canon);
        }
    }
    out
}

/// Partition wallet UTXOs into deterministic, permutation-invariant on-chain Privacy Islands
/// using Union-Find.
///
/// Two UTXOs belong to the same on-chain island ONLY if they share:
/// 1. The same non-empty normalized `address` (reused address), OR
/// 2. The same parent `txid` when NEITHER UTXO is a CoinJoin output (outputs from
///    equal-output CoinJoins belong to independent anonymity sets and are NOT one island).
///
/// Identical free-text labels (such as `"Postmix"` or `"Change"`) are semantic buckets,
/// not on-chain links, and never merge separate UTXOs into one island.
#[must_use]
pub fn build_privacy_islands(utxos: &[WalletUtxo]) -> Vec<PrivacyIsland> {
    let n = utxos.len();
    if n == 0 {
        return Vec::new();
    }

    let utxo_tags: Vec<BTreeSet<String>> = utxos.iter().map(utxo_canonical_tags).collect();

    let mut dsu = DisjointSet::new(n);
    let mut by_txid: BTreeMap<bitcoin::Txid, usize> = BTreeMap::new();
    let mut by_addr: BTreeMap<String, usize> = BTreeMap::new();

    for (i, u) in utxos.iter().enumerate() {
        let is_coinjoin = utxo_tags[i].contains("coinjoin");

        // Shared non-CoinJoin txid creates an on-chain island (e.g., co-created change/outputs).
        if !is_coinjoin {
            if let Some(&prev) = by_txid.get(&u.outpoint.txid) {
                dsu.union(prev, i);
            } else {
                by_txid.insert(u.outpoint.txid, i);
            }
        }

        // Reused address ALWAYS links UTXOs on chain.
        if let Some(ref addr) = u.address {
            let key = normalize_address_key(addr);
            if !key.is_empty() {
                if let Some(&prev) = by_addr.get(&key) {
                    dsu.union(prev, i);
                } else {
                    by_addr.insert(key, i);
                }
            }
        }
    }

    let mut groups: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    for i in 0..n {
        let root = dsu.find(i);
        groups.entry(root).or_default().push(i);
    }

    let mut islands: Vec<PrivacyIsland> = groups
        .into_values()
        .map(|members| {
            let mut outpoints = Vec::with_capacity(members.len());
            let mut total_sats = 0u64;
            let mut labels = BTreeSet::new();
            let mut tags = BTreeSet::new();
            for idx in members {
                let u = &utxos[idx];
                outpoints.push(u.outpoint);
                total_sats = total_sats.saturating_add(u.value_sats);
                if let Some(ref l) = u.label {
                    let t = l.trim();
                    if !t.is_empty() {
                        labels.insert(t.to_string());
                    }
                }
                for tag in &utxo_tags[idx] {
                    tags.insert(tag.clone());
                }
            }
            outpoints.sort();
            PrivacyIsland {
                island_id: 0,
                outpoints,
                total_sats,
                labels: labels.into_iter().collect(),
                tags: tags.into_iter().collect(),
            }
        })
        .collect();

    // Sort deterministically by minimum OutPoint so island_id is permutation-invariant!
    islands.sort_by(|a, b| a.outpoints.first().cmp(&b.outpoints.first()));
    for (id, island) in islands.iter_mut().enumerate() {
        island.island_id = id;
    }
    islands
}

/// Simulate consolidating `request.selected_outpoints` into a single output and
/// report merged privacy islands, KYC/Non-KYC/CoinJoin tag crossings, economic
/// fee savings, and a full transaction audit of the resulting consolidation.
pub fn simulate_consolidation(
    inventory: &[WalletUtxo],
    request: &ConsolidationRequest,
    boltzmann_config: &BoltzmannConfig,
) -> Result<ConsolidationPlan, PlannerError> {
    if request.selected_outpoints.is_empty() {
        return Err(PlannerError::EmptySelection);
    }
    if matches!(request.destination_script_class, ScriptClass::OpReturn) {
        return Err(PlannerError::UnsupportedScriptClass(ScriptClass::OpReturn));
    }
    if !request.target_fee_rate_sat_vb.is_finite()
        || request.target_fee_rate_sat_vb < 0.0
        || request.target_fee_rate_sat_vb > 100_000_000.0
        || !request.future_fee_rate_sat_vb.is_finite()
        || request.future_fee_rate_sat_vb < 0.0
        || request.future_fee_rate_sat_vb > 100_000_000.0
    {
        return Err(PlannerError::InvalidFeeRate);
    }

    let inv_map: BTreeMap<OutPoint, &WalletUtxo> =
        inventory.iter().map(|u| (u.outpoint, u)).collect();

    let mut selected: Vec<&WalletUtxo> = Vec::with_capacity(request.selected_outpoints.len());
    let mut seen_sel = BTreeSet::new();
    for &op in &request.selected_outpoints {
        if !seen_sel.insert(op) {
            continue;
        }
        let Some(&utxo) = inv_map.get(&op) else {
            return Err(PlannerError::UnknownOutpoint(op));
        };
        if matches!(utxo.script_class, ScriptClass::OpReturn) {
            return Err(PlannerError::UnsupportedScriptClass(ScriptClass::OpReturn));
        }
        selected.push(utxo);
    }

    let all_islands = build_privacy_islands(inventory);
    let selected_set: BTreeSet<OutPoint> = selected.iter().map(|u| u.outpoint).collect();
    let islands_merged: Vec<PrivacyIsland> = all_islands
        .into_iter()
        .filter(|isl| isl.outpoints.iter().any(|op| selected_set.contains(op)))
        .collect();

    // Check tag crossings across ALL merged privacy islands and selected UTXOs (including
    // critical CoinJoin + CoinJoin consolidation and unlabeled-vs-labeled warnings).
    let tag_crossings = detect_tag_crossings(&selected, &islands_merged);

    let total_input_sats = selected
        .iter()
        .fold(0u64, |acc, u| acc.saturating_add(u.value_sats));

    // Exact BIP-141 WU calculation including CompactSize varint for >= 253 inputs.
    let (consolidation_wu, consolidation_vbytes) =
        estimate_consolidation_weight_and_vbytes(&selected, request.destination_script_class);

    let fee_f64 = (consolidation_vbytes as f64 * request.target_fee_rate_sat_vb).ceil();
    let consolidation_fee_sats = if fee_f64 >= u64::MAX as f64 {
        u64::MAX
    } else {
        fee_f64.max(0.0) as u64
    };
    let consolidated_output_sats = total_input_sats.saturating_sub(consolidation_fee_sats);

    let mut frozen_or_dust_warnings = Vec::new();
    for u in &selected {
        if !u.spendable {
            frozen_or_dust_warnings.push(format!(
                "UTXO {} is marked unspendable/frozen in BIP-329 metadata.",
                u.outpoint
            ));
        }
        if u.value_sats <= crate::heuristics::DUST_SURVEILLANCE_MAX_SATS {
            frozen_or_dust_warnings.push(format!(
                "UTXO {} ({} sats) is dust-sized and risks linking surveillance dust to your savings.",
                u.outpoint, u.value_sats
            ));
        }
        let today_input_cost = ((estimated_input_wu(u.script_class) as f64 / 4.0)
            * request.target_fee_rate_sat_vb)
            .ceil() as u64;
        if request.target_fee_rate_sat_vb > 0.0 && u.value_sats <= today_input_cost {
            frozen_or_dust_warnings.push(format!(
                "UTXO {} ({} sats) is economically unspendable at {:.1} sat/vB (spend cost ~{} sats exceeds value).",
                u.outpoint, u.value_sats, request.target_fee_rate_sat_vb, today_input_cost
            ));
        }
    }

    let dest_dust_limit = dust_threshold_sats(request.destination_script_class);
    if consolidation_fee_sats >= total_input_sats {
        frozen_or_dust_warnings.push(format!(
            "Consolidation is insolvent: estimated fee ({consolidation_fee_sats} sats) meets or exceeds total input value ({total_input_sats} sats)."
        ));
    } else if consolidated_output_sats < dest_dust_limit {
        frozen_or_dust_warnings.push(format!(
            "Consolidated output ({consolidated_output_sats} sats) falls below the standard dust limit ({dest_dust_limit} sats) for {}.",
            request.destination_script_class.label()
        ));
    }

    // Economic future savings:
    // Each input's avoided future spend cost is capped at `min(utxo.value_sats, future_input_cost)`
    // because a rational wallet will abandon a UTXO rather than spend more in fees than it holds!
    let future_avoided_gross_i128: i128 = selected
        .iter()
        .map(|u| {
            let raw_cost = ((estimated_input_wu(u.script_class) as f64 / 4.0)
                * request.future_fee_rate_sat_vb)
                .round();
            let capped_cost = if raw_cost <= 0.0 {
                0u64
            } else if raw_cost >= u.value_sats as f64 {
                u.value_sats
            } else {
                raw_cost as u64
            };
            i128::from(capped_cost)
        })
        .sum();
    let future_single_spend_cost = ((estimated_input_wu(request.destination_script_class) as f64
        / 4.0)
        * request.future_fee_rate_sat_vb)
        .round();
    let future_single_capped = if future_single_spend_cost <= 0.0 {
        0i128
    } else if future_single_spend_cost >= consolidated_output_sats as f64 {
        i128::from(consolidated_output_sats)
    } else {
        future_single_spend_cost as i128
    };
    let net_i128 =
        future_avoided_gross_i128 - future_single_capped - i128::from(consolidation_fee_sats);
    let net_future_savings_sats = net_i128.clamp(i128::from(i64::MIN), i128::from(i64::MAX)) as i64;

    // Construct a clean synthetic ResolvedTransaction preserving real address reuse and
    // passing exact estimated signed weight/vsize into the audit engine.
    let simulated_tx = build_simulated_tx(&selected, consolidated_output_sats, request);
    let audit_opts = AuditOptions {
        estimated_signed_weight_wu: Some(consolidation_wu),
        estimated_signed_vsize: Some(consolidation_vbytes),
        ..AuditOptions::default()
    };
    let simulated_audit =
        crate::audit_transaction_with_options(&simulated_tx, boltzmann_config, &audit_opts);

    Ok(ConsolidationPlan {
        schema_version: SCHEMA_VERSION,
        input_count: selected.len(),
        total_input_sats,
        islands_merged,
        tag_crossings,
        frozen_or_dust_warnings,
        consolidation_vbytes,
        consolidation_fee_sats,
        consolidated_output_sats,
        net_future_savings_sats,
        simulated_audit,
    })
}

fn compact_size_wu(n: usize) -> u64 {
    let n = n as u64;
    let bytes: u64 = if n < 253 {
        1
    } else if n <= 0xFFFF {
        3
    } else if n <= 0xFFFF_FFFF {
        5
    } else {
        9
    };
    bytes * 4
}

fn is_segwit_input(cls: ScriptClass) -> bool {
    matches!(
        cls,
        ScriptClass::P2tr
            | ScriptClass::P2wpkh
            | ScriptClass::P2wsh
            | ScriptClass::P2sh
            | ScriptClass::P2a
    )
}

fn estimate_consolidation_weight_and_vbytes(
    selected: &[&WalletUtxo],
    dest: ScriptClass,
) -> (u64, u64) {
    // Base tx header: nVersion (4 B) + nLockTime (4 B) = 32 WU + varints (inputs, 1 output).
    let mut wu: u64 = 32 + compact_size_wu(selected.len()) + compact_size_wu(1);
    let has_segwit = selected.iter().any(|u| is_segwit_input(u.script_class));
    if has_segwit {
        wu = wu.saturating_add(2); // BIP-141 marker + flag = 2 WU
    }
    for u in selected {
        wu = wu.saturating_add(estimated_input_wu(u.script_class));
    }
    wu = wu.saturating_add(estimated_output_wu(dest));
    (wu, wu.div_ceil(4))
}

/// Exact standard single-sig input weight in BIP-141 weight units (WU).
#[must_use]
pub const fn estimated_input_wu(cls: ScriptClass) -> u64 {
    match cls {
        // 41 base bytes (164 WU) + 66 witness bytes (66 WU) = 230 WU (57.5 vB)
        ScriptClass::P2tr => 230,
        // 41 base bytes (164 WU) + 108 witness bytes (108 WU) = 272 WU (68.0 vB)
        ScriptClass::P2wpkh => 272,
        // Wrapped P2SH-P2WPKH: 64 base bytes (256 WU) + 108 witness bytes (108 WU) = 364 WU (91.0 vB)
        ScriptClass::P2sh => 364,
        // Standard 2-of-3 P2WSH: 41 base (164 WU) + 255 witness (255 WU) = 419 WU (~104.75 vB)
        ScriptClass::P2wsh => 420,
        // Legacy P2PKH: 148 base bytes * 4 = 592 WU
        ScriptClass::P2pkh => 592,
        // Legacy P2PK: 114 base bytes * 4 = 456 WU
        ScriptClass::P2pk => 456,
        // Bare multisig conservative: 220 * 4 = 880 WU
        ScriptClass::BareMultisig => 880,
        // BIP-433 P2A: 41 base bytes (164 WU) + 1 empty witness byte (1 WU) = 165 WU (41.25 vB)
        ScriptClass::P2a => 165,
        ScriptClass::OpReturn | ScriptClass::Unknown => 272,
    }
}

/// Exact output weight in BIP-141 weight units (WU).
#[must_use]
pub const fn estimated_output_wu(cls: ScriptClass) -> u64 {
    match cls {
        ScriptClass::P2wpkh => 31 * 4,
        ScriptClass::P2sh => 32 * 4,
        ScriptClass::P2pkh => 34 * 4,
        ScriptClass::P2tr | ScriptClass::P2wsh => 43 * 4,
        ScriptClass::P2a => 13 * 4,
        _ => 34 * 4,
    }
}

/// Conservative standard single-sig virtual byte sizes per input script class (ceiling of WU / 4).
#[must_use]
pub const fn estimated_input_vbytes(cls: ScriptClass) -> u64 {
    estimated_input_wu(cls).div_ceil(4)
}

/// Standard virtual byte sizes per output script class.
#[must_use]
pub const fn estimated_output_vbytes(cls: ScriptClass) -> u64 {
    estimated_output_wu(cls).div_ceil(4)
}

/// Standard Bitcoin Core relay dust threshold (satoshis at 3 sat/vB dust relay fee).
#[must_use]
pub const fn dust_threshold_sats(cls: ScriptClass) -> u64 {
    match cls {
        ScriptClass::P2wpkh => 294,
        ScriptClass::P2tr | ScriptClass::P2wsh => 330,
        ScriptClass::P2sh | ScriptClass::P2pkh | ScriptClass::P2pk | ScriptClass::BareMultisig => {
            546
        }
        ScriptClass::P2a => 240,
        ScriptClass::OpReturn | ScriptClass::Unknown => 546,
    }
}

/// Canonicalize explicit user-supplied or inferred origin tags so documented aliases
/// (`"exchange"`, `"p2p"`, `"whirlpool"`, `"no_kyc"`, etc.) always map to canonical crossing tags.
#[must_use]
pub fn canonicalize_tag(raw: &str) -> String {
    let lower = raw.trim().to_ascii_lowercase();
    match lower.as_str() {
        "exchange" | "cex" | "kyc" => "kyc".to_string(),
        "non-kyc" | "non_kyc" | "nonkyc" | "no-kyc" | "no_kyc" | "nokyc" | "kyc-free"
        | "kyc_free" | "p2p" => "non-kyc".to_string(),
        "coinjoin" | "whirlpool" | "wabisabi" | "joinmarket" | "postmix" | "cj" => {
            "coinjoin".to_string()
        }
        "mined" | "mining" | "coinbase" => "mined".to_string(),
        "toxic" | "toxic-change" | "toxic_change" | "doxx" | "doxxed" | "doxxic" | "dust" => {
            "toxic-change".to_string()
        }
        other => other.to_string(),
    }
}

fn has_word(tokens: &[&str], word: &str) -> bool {
    tokens.contains(&word)
}

fn has_adjacent(tokens: &[&str], a: &str, b: &str) -> bool {
    tokens.windows(2).any(|w| w[0] == a && w[1] == b)
}

fn infer_origin_tags(label: &str) -> Vec<&'static str> {
    let lower = label.to_ascii_lowercase();
    let tokens: Vec<&str> = lower
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|s| !s.is_empty())
        .collect();
    let mut tags = Vec::new();

    // Token-level negation check for KYC: handles "non-kyc", "non_kyc", "non kyc", "no-kyc",
    // "no_kyc", "no kyc", "kyc-free", "kyc free", "ohne kyc", "without kyc", "nokyc", "nonkyc",
    // WITHOUT falsely matching "piano kyc" (whose tokens are ["piano", "kyc"]).
    let mut kyc_positive = false;
    let mut kyc_negated =
        has_word(&tokens, "nokyc") || has_word(&tokens, "nonkyc") || has_word(&tokens, "kycfree");

    for (i, &tok) in tokens.iter().enumerate() {
        if tok == "kyc" {
            let prev_neg = i > 0
                && matches!(
                    tokens[i - 1],
                    "no" | "non" | "not" | "without" | "ohne" | "anti" | "un" | "zero"
                );
            let next_free = tokens.get(i + 1).is_some_and(|&n| n == "free");
            if prev_neg || next_free {
                kyc_negated = true;
            } else {
                kyc_positive = true;
            }
        }
    }

    let has_p2p_venue = has_word(&tokens, "p2p")
        || has_word(&tokens, "bisq")
        || has_word(&tokens, "robosats")
        || has_word(&tokens, "hodlhodl")
        || has_adjacent(&tokens, "hodl", "hodl")
        || has_word(&tokens, "peach")
        || has_word(&tokens, "vexl")
        || has_word(&tokens, "agoradesk")
        || has_word(&tokens, "dex");

    if kyc_negated || has_p2p_venue {
        tags.push("non-kyc");
    }

    let has_named_kyc_venue = has_word(&tokens, "coinbase")
        || has_word(&tokens, "kraken")
        || has_word(&tokens, "binance")
        || has_word(&tokens, "river")
        || has_word(&tokens, "strike")
        || has_word(&tokens, "swan")
        || has_word(&tokens, "gemini")
        || has_word(&tokens, "bitstamp")
        || has_word(&tokens, "shakepay")
        || has_word(&tokens, "cashapp");

    // Generic word "exchange" implies KYC ONLY when the label does not explicitly mark P2P / non-KYC
    // (so "Bisq non-KYC exchange" stays cleanly ["non-kyc"]).
    let has_generic_exchange = has_word(&tokens, "exchange") && !kyc_negated && !has_p2p_venue;

    if kyc_positive || has_named_kyc_venue || has_generic_exchange {
        tags.push("kyc");
    }

    if has_word(&tokens, "mined")
        || has_word(&tokens, "mining")
        || has_word(&tokens, "ocean")
        || has_word(&tokens, "braiins")
    {
        tags.push("mined");
    }
    if has_word(&tokens, "coinjoin")
        || has_word(&tokens, "whirlpool")
        || has_word(&tokens, "wabisabi")
        || has_word(&tokens, "joinmarket")
        || has_word(&tokens, "postmix")
    {
        tags.push("coinjoin");
    }
    if has_word(&tokens, "toxic")
        || has_word(&tokens, "doxx")
        || has_word(&tokens, "doxxed")
        || has_word(&tokens, "doxxic")
        || has_word(&tokens, "dust")
    {
        tags.push("toxic-change");
    }
    tags
}

fn detect_tag_crossings(
    selected: &[&WalletUtxo],
    islands_merged: &[PrivacyIsland],
) -> Vec<TagCrossing> {
    let mut all_tags: BTreeSet<String> = BTreeSet::new();
    let mut selected_coinjoin_count = 0usize;
    let mut has_unlabeled_selected = false;

    for u in selected {
        let u_tags = utxo_canonical_tags(u);
        if u_tags.contains("coinjoin") {
            selected_coinjoin_count += 1;
        }
        let has_label = u.label.as_deref().is_some_and(|l| !l.trim().is_empty());
        if u_tags.is_empty() && !has_label {
            has_unlabeled_selected = true;
        }
        all_tags.extend(u_tags);
    }
    for isl in islands_merged {
        for tag in &isl.tags {
            let canon = canonicalize_tag(tag);
            if !canon.is_empty() {
                all_tags.insert(canon);
            }
        }
    }

    let mut crossings = Vec::new();

    // Critical CoinJoin + CoinJoin consolidation check!
    if selected_coinjoin_count >= 2 {
        crossings.push(TagCrossing {
            tag_a: "coinjoin".to_string(),
            tag_b: "coinjoin".to_string(),
            warning: format!(
                "Consolidating {selected_coinjoin_count} post-mix CoinJoin UTXOs together links them under Common-Input-Ownership and collapses the anonymity set gained from mixing."
            ),
        });
    }

    let pairs: &[(&str, &str, &str)] = &[
        (
            "kyc",
            "non-kyc",
            "Consolidating KYC-linked UTXOs with Non-KYC / P2P UTXOs permanently links your identity to the Non-KYC coins via Common-Input-Ownership.",
        ),
        (
            "kyc",
            "coinjoin",
            "Consolidating KYC UTXOs with post-mix CoinJoin outputs destroys the privacy gained from mixing.",
        ),
        (
            "kyc",
            "mined",
            "Consolidating KYC UTXOs with self-mined coins links your mining payouts to a KYC identity.",
        ),
        (
            "coinjoin",
            "non-kyc",
            "Combining post-mix CoinJoin outputs with unmixed Non-KYC UTXOs can correlate your CoinJoin identity with external P2P history.",
        ),
        (
            "coinjoin",
            "mined",
            "Combining post-mix CoinJoin outputs with self-mined coins links your mining payouts to your post-mix spend cluster.",
        ),
        (
            "coinjoin",
            "toxic-change",
            "Merging toxic change back with post-mix CoinJoin outputs re-links your mixed coins to pre-mix history.",
        ),
        (
            "non-kyc",
            "toxic-change",
            "Merging toxic / doxxic change with Non-KYC coins links your private UTXOs to tainted change history.",
        ),
        (
            "mined",
            "toxic-change",
            "Merging toxic / doxxic change with self-mined coins links your mining payouts to tainted change history.",
        ),
    ];

    for &(a, b, msg) in pairs {
        if all_tags.contains(a) && all_tags.contains(b) {
            crossings.push(TagCrossing {
                tag_a: a.to_string(),
                tag_b: b.to_string(),
                warning: msg.to_string(),
            });
        }
    }

    // Warn when unlabeled / unknown-provenance UTXOs are consolidated alongside tagged UTXOs.
    if has_unlabeled_selected {
        for sensitive in ["kyc", "coinjoin", "non-kyc", "mined"] {
            if all_tags.contains(sensitive) {
                crossings.push(TagCrossing {
                    tag_a: "unlabeled".to_string(),
                    tag_b: sensitive.to_string(),
                    warning: format!(
                        "One or more selected UTXOs have unknown/unlabeled provenance and are being merged with `{sensitive}` coins. Verify and label unknown UTXOs before consolidating."
                    ),
                });
                break;
            }
        }
    }

    crossings
}

/// Build a unique collision-free synthetic script from a `domain` tag (`1` for inputs, `2` for output)
/// and a `u32` index so large consolidations (even > 256 inputs) never collide or trigger false AddressReuse.
fn synthetic_script(cls: ScriptClass, domain: u8, index: u32) -> ScriptBuf {
    let idx_bytes = index.to_le_bytes();
    let mut hash20 = [0u8; 20];
    hash20[0] = domain;
    hash20[1..5].copy_from_slice(&idx_bytes);
    let mut hash32 = [0u8; 32];
    hash32[0] = domain;
    hash32[1..5].copy_from_slice(&idx_bytes);
    match cls {
        ScriptClass::P2tr => {
            let mut b = vec![0x51, 0x20];
            b.extend_from_slice(&hash32);
            ScriptBuf::from_bytes(b)
        }
        ScriptClass::P2wsh => ScriptBuf::new_p2wsh(&bitcoin::WScriptHash::from_byte_array(hash32)),
        ScriptClass::P2pkh => ScriptBuf::new_p2pkh(&bitcoin::PubkeyHash::from_byte_array(hash20)),
        ScriptClass::P2sh => ScriptBuf::new_p2sh(&bitcoin::ScriptHash::from_byte_array(hash20)),
        ScriptClass::P2a => ScriptBuf::from_bytes(vec![0x51, 0x02, 0x4e, 0x73]),
        _ => ScriptBuf::new_p2wpkh(&WPubkeyHash::from_byte_array(hash20)),
    }
}

fn build_simulated_tx(
    selected: &[&WalletUtxo],
    output_sats: u64,
    request: &ConsolidationRequest,
) -> crate::model::ResolvedTransaction {
    // Preserve REAL address reuse across selected UTXOs by mapping identical normalized
    // addresses to the same synthetic scriptPubKey.
    let mut addr_to_script: BTreeMap<String, ScriptBuf> = BTreeMap::new();
    let mut next_script_idx: u32 = 0;

    let inputs: Vec<TxIn> = selected
        .iter()
        .map(|u| TxIn {
            previous_output: u.outpoint,
            script_sig: ScriptBuf::new(),
            sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
            witness: Witness::new(),
        })
        .collect();
    let prevouts: Vec<Option<TxOut>> = selected
        .iter()
        .map(|u| {
            let script_pubkey = if let Some(ref addr) = u.address {
                let key = normalize_address_key(addr);
                if key.is_empty() {
                    let s = synthetic_script(u.script_class, 1, next_script_idx);
                    next_script_idx += 1;
                    s
                } else {
                    addr_to_script
                        .entry(key)
                        .or_insert_with(|| {
                            let s = synthetic_script(u.script_class, 1, next_script_idx);
                            next_script_idx += 1;
                            s
                        })
                        .clone()
                }
            } else {
                let s = synthetic_script(u.script_class, 1, next_script_idx);
                next_script_idx += 1;
                s
            };
            Some(TxOut {
                value: Amount::from_sat(u.value_sats),
                script_pubkey,
            })
        })
        .collect();
    let tx = Transaction {
        version: Version::TWO,
        // Use a modern height-based anti-fee-sniping locktime instead of LockTime::ZERO
        // so simulated audits do not emit artificial `nLockTime = 0` noise.
        lock_time: LockTime::from_consensus(850_000),
        input: inputs,
        output: vec![TxOut {
            value: Amount::from_sat(output_sats),
            script_pubkey: synthetic_script(request.destination_script_class, 2, 0),
        }],
    };
    crate::model::ResolvedTransaction::from_tx_and_prevouts(
        tx,
        prevouts,
        TxStatus::UnsignedPsbt,
        request.network,
    )
}

struct DisjointSet {
    parent: Vec<usize>,
    rank: Vec<u8>,
}

impl DisjointSet {
    fn new(n: usize) -> Self {
        Self {
            parent: (0..n).collect(),
            rank: vec![0; n],
        }
    }

    fn find(&mut self, mut x: usize) -> usize {
        while self.parent[x] != x {
            let grand = self.parent[self.parent[x]];
            self.parent[x] = grand;
            x = grand;
        }
        x
    }

    fn union(&mut self, a: usize, b: usize) {
        let ra = self.find(a);
        let rb = self.find(b);
        if ra == rb {
            return;
        }
        match self.rank[ra].cmp(&self.rank[rb]) {
            std::cmp::Ordering::Less => self.parent[ra] = rb,
            std::cmp::Ordering::Greater => self.parent[rb] = ra,
            std::cmp::Ordering::Equal => {
                self.parent[rb] = ra;
                self.rank[ra] = self.rank[ra].saturating_add(1);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use bitcoin::Txid;

    use super::*;

    #[test]
    fn bip329_roundtrip_and_privacy_islands_detect_kyc_crossing() {
        let txid_a = Txid::from_byte_array([0x11; 32]);
        let txid_b = Txid::from_byte_array([0x22; 32]);
        let op1 = OutPoint {
            txid: txid_a,
            vout: 0,
        };
        let op2 = OutPoint {
            txid: txid_a,
            vout: 1,
        };
        let op3 = OutPoint {
            txid: txid_b,
            vout: 0,
        };

        let jsonl = format!(
            "\u{FEFF}{{\"type\":\"output\",\"ref\":\"{op1}\",\"label\":\"Kraken KYC withdrawal\",\"spendable\":true,\"height\":850000,\"custom_wallet_field\":\"keep_me\"}}\n\
             {{\"type\":\"output\",\"ref\":\"{op3}\",\"label\":\"Bisq Non-KYC trade\",\"spendable\":true}}\n"
        );
        let records = parse_bip329_jsonl(&jsonl).expect("valid bip329 with BOM");
        assert_eq!(records.len(), 2);
        assert_eq!(records[0].height, Some(850_000));
        assert_eq!(
            records[0].extra.get("custom_wallet_field"),
            Some(&serde_json::json!("keep_me"))
        );
        let reserialized = to_bip329_jsonl(&records).expect("serialize");
        assert_eq!(parse_bip329_jsonl(&reserialized).expect("reparse"), records);

        let mut inventory = vec![
            WalletUtxo {
                outpoint: op1,
                value_sats: 1_000_000,
                script_class: ScriptClass::P2wpkh,
                address: Some("bc1qone".into()),
                label: None,
                tags: Vec::new(),
                spendable: true,
            },
            WalletUtxo {
                outpoint: op2,
                value_sats: 500_000,
                script_class: ScriptClass::P2wpkh,
                address: Some("bc1qtwo".into()),
                label: None,
                tags: Vec::new(),
                spendable: true,
            },
            WalletUtxo {
                outpoint: op3,
                value_sats: 800_000,
                script_class: ScriptClass::P2tr,
                address: Some("bc1pthree".into()),
                label: None,
                tags: Vec::new(),
                spendable: true,
            },
        ];
        apply_bip329_records(&mut inventory, &records);

        // op1 and op2 share non-CoinJoin txid_a -> same island; op3 is a separate island.
        let islands = build_privacy_islands(&inventory);
        assert_eq!(islands.len(), 2);

        let plan = simulate_consolidation(
            &inventory,
            &ConsolidationRequest {
                selected_outpoints: vec![op1, op2, op3],
                target_fee_rate_sat_vb: 2.0,
                future_fee_rate_sat_vb: 25.0,
                destination_script_class: ScriptClass::P2tr,
                network: Network::Bitcoin,
            },
            &BoltzmannConfig::default(),
        )
        .expect("plan succeeds");

        assert_eq!(plan.schema_version, SCHEMA_VERSION);
        assert_eq!(plan.islands_merged.len(), 2);
        assert!(
            plan.tag_crossings
                .iter()
                .any(|c| c.tag_a == "kyc" && c.tag_b == "non-kyc"),
            "must flag KYC + Non-KYC tag crossing"
        );
        assert!(plan.net_future_savings_sats > 0);
        assert_eq!(
            plan.consolidated_output_sats + plan.consolidation_fee_sats,
            plan.total_input_sats
        );
    }

    #[test]
    fn corrupt_bip329_reports_line_number() {
        let bad = "{\"type\":\"tx\",\"ref\":\"abc\"}\nnot-json\n";
        let err = parse_bip329_jsonl(bad).expect_err("must reject bad line");
        assert!(matches!(
            err,
            PlannerError::InvalidBip329Line { line: 2, .. }
        ));
    }

    #[test]
    fn transitive_island_crossing_and_word_boundary_tag_inference() {
        let txid_a = Txid::from_byte_array([0x31; 32]);
        let txid_b = Txid::from_byte_array([0x32; 32]);
        let op1 = OutPoint {
            txid: txid_a,
            vout: 0,
        };
        let op2 = OutPoint {
            txid: txid_a,
            vout: 1,
        };
        let op3 = OutPoint {
            txid: txid_b,
            vout: 0,
        };

        let mut inventory = vec![
            WalletUtxo {
                outpoint: op1,
                value_sats: 1_000_000,
                script_class: ScriptClass::P2wpkh,
                address: Some("bc1qone".into()),
                label: Some("Coinbase withdrawal".into()),
                tags: Vec::new(),
                spendable: true,
            },
            WalletUtxo {
                outpoint: op2,
                value_sats: 500_000,
                script_class: ScriptClass::P2wpkh,
                address: Some("bc1qtwo".into()),
                label: Some("driver license renewal refund".into()),
                tags: Vec::new(),
                spendable: true,
            },
            WalletUtxo {
                outpoint: op3,
                value_sats: 800_000,
                script_class: ScriptClass::P2tr,
                address: Some("bc1pthree".into()),
                label: Some("p2p non kyc meetup".into()),
                tags: Vec::new(),
                spendable: true,
            },
        ];

        assert!(infer_origin_tags("driver license renewal refund").is_empty());
        assert_eq!(infer_origin_tags("p2p non kyc meetup"), vec!["non-kyc"]);
        assert_eq!(infer_origin_tags("no_kyc savings"), vec!["non-kyc"]);
        assert_eq!(infer_origin_tags("kyc-free coin"), vec!["non-kyc"]);
        assert_eq!(infer_origin_tags("ohne kyc"), vec!["non-kyc"]);
        assert_eq!(infer_origin_tags("Bisq non-KYC exchange"), vec!["non-kyc"]);
        assert_eq!(infer_origin_tags("piano kyc"), vec!["kyc"]);
        assert_eq!(infer_origin_tags("Hodl Hodl trade"), vec!["non-kyc"]);

        let plan = simulate_consolidation(
            &inventory,
            &ConsolidationRequest {
                selected_outpoints: vec![op2, op3],
                target_fee_rate_sat_vb: 2.0,
                future_fee_rate_sat_vb: 20.0,
                destination_script_class: ScriptClass::P2tr,
                network: Network::Bitcoin,
            },
            &BoltzmannConfig::default(),
        )
        .expect("plan succeeds");

        assert!(
            plan.tag_crossings
                .iter()
                .any(|c| c.tag_a == "kyc" && c.tag_b == "non-kyc"),
            "transitive island-level KYC crossing must be flagged"
        );

        let err = simulate_consolidation(
            &inventory,
            &ConsolidationRequest {
                selected_outpoints: vec![op2, op3],
                target_fee_rate_sat_vb: 1e12,
                future_fee_rate_sat_vb: 20.0,
                destination_script_class: ScriptClass::P2tr,
                network: Network::Bitcoin,
            },
            &BoltzmannConfig::default(),
        )
        .expect_err("extreme fee rate must fail");
        assert!(matches!(err, PlannerError::InvalidFeeRate));

        let records = parse_bip329_jsonl(
            "{\"type\":\"addr\",\"ref\":\"BC1QONE\",\"label\":\"Generic addr label\"}\n",
        )
        .expect("valid addr record");
        apply_bip329_records(&mut inventory, &records);
        assert_eq!(inventory[0].label.as_deref(), Some("Coinbase withdrawal"));
    }

    #[test]
    fn large_consolidation_above_256_inputs_has_no_synthetic_address_reuse() {
        let inventory: Vec<WalletUtxo> = (0..260u32)
            .map(|i| WalletUtxo {
                outpoint: OutPoint {
                    txid: Txid::from_byte_array({
                        let mut b = [0u8; 32];
                        b[0..4].copy_from_slice(&i.to_le_bytes());
                        b
                    }),
                    vout: 0,
                },
                value_sats: 100_000,
                script_class: ScriptClass::P2wpkh,
                address: None,
                label: None,
                tags: Vec::new(),
                spendable: true,
            })
            .collect();
        let selected: Vec<OutPoint> = inventory.iter().map(|u| u.outpoint).collect();
        let plan = simulate_consolidation(
            &inventory,
            &ConsolidationRequest {
                selected_outpoints: selected,
                target_fee_rate_sat_vb: 1.0,
                future_fee_rate_sat_vb: 10.0,
                destination_script_class: ScriptClass::P2tr,
                network: Network::Bitcoin,
            },
            &BoltzmannConfig::default(),
        )
        .expect("260-input consolidation succeeds");

        assert!(
            !plan
                .simulated_audit
                .findings
                .iter()
                .any(|f| f.id == crate::model::HeuristicId::AddressReuse),
            "260 synthetic inputs must never collide into false AddressReuse"
        );
    }
}
